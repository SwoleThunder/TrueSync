package sync

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/zkvault/vault/internal/config"
	"github.com/zkvault/vault/internal/crypto/v1"
	"github.com/zkvault/vault/internal/engine"
	"github.com/zkvault/vault/internal/providers"
	"github.com/zkvault/vault/internal/providers/local"
	"github.com/zkvault/vault/internal/providers/s3"
)

// SyncStats summarizes the files affected by a push or pull run.
type SyncStats struct {
	Uploaded   int
	Downloaded int
	Deleted    int
	Skipped    int
}

// DecryptedEntry represents one logical file entry decoded from the encrypted remote manifest.
type DecryptedEntry struct {
	Path      string
	ObjectKey string
	Size      int64
	SyncedAt  time.Time
}

// Syncer coordinates zero-knowledge encryption, opaque metadata, delete sync, and transfers.
type Syncer struct {
	cfg         *config.Config
	provider    providers.Provider
	vaultKey    []byte
	pool        *engine.Pool
	manifestKey string
	statePath   string
}

// NewProvider instantiates the storage backend configured by STORAGE_PROVIDER.
func NewProvider(ctx context.Context, cfg *config.Config) (providers.Provider, error) {
	switch strings.ToLower(cfg.StorageProvider) {
	case "s3":
		return s3.NewS3Provider(
			ctx,
			cfg.S3Endpoint,
			cfg.S3Bucket,
			cfg.S3Region,
			cfg.S3AccessKey,
			cfg.S3SecretKey,
			cfg.S3UseSSL,
		)
	case "local", "":
		return local.NewLocalProvider(cfg.VaultStoragePath)
	default:
		return nil, fmt.Errorf("unsupported storage provider: %s", cfg.StorageProvider)
	}
}

// NewSyncer creates a Syncer wired to a storage provider and reusable worker pool.
func NewSyncer(cfg *config.Config, provider providers.Provider, vaultKey []byte, pool *engine.Pool) *Syncer {
	manifestKey := cfg.VaultManifestKey
	if manifestKey == "" {
		manifestKey = "manifest.zkv"
	}
	return &Syncer{
		cfg:         cfg,
		provider:    provider,
		vaultKey:    vaultKey,
		pool:        pool,
		manifestKey: manifestKey,
		statePath:   filepath.Join(cfg.VaultStoragePath, "sync-state.json"),
	}
}

// Push encrypts new/modified files under opaque keys, propagates local deletions, and updates manifest.zkv.
func (s *Syncer) Push(ctx context.Context, localDir string) (SyncStats, error) {
	var stats SyncStats

	if _, err := os.Stat(localDir); err != nil {
		return stats, fmt.Errorf("sync directory not accessible: %w", err)
	}
	if err := os.MkdirAll(s.cfg.VaultTempPath, 0700); err != nil {
		return stats, fmt.Errorf("failed to prepare temp directory: %w", err)
	}

	// Load authoritative encrypted manifest from remote storage when present.
	manifest, hasRemote, err := s.loadRemoteManifest(ctx)
	if err != nil {
		return stats, fmt.Errorf("failed to load remote manifest: %w", err)
	}

	seen := make(map[string]bool)
	var obsoleteKeys []string

	err = filepath.Walk(localDir, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if info.IsDir() {
			if info.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		// Skip already-encrypted artifacts and temporary staging files.
		if strings.HasSuffix(info.Name(), ".zkv") || strings.HasSuffix(info.Name(), ".truesync.tmp") {
			return nil
		}

		rel, err := filepath.Rel(localDir, path)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		seen[relSlash] = true

		hash, err := HashFile(path)
		if err != nil {
			return err
		}

		existing, exists := manifest.Files[relSlash]
		if exists && existing.SHA256 == hash && existing.ObjectKey != "" {
			slog.Info("Skipping unchanged file", "file", relSlash)
			stats.Skipped++
			return nil
		}

		// Upload new content under a fresh opaque key for atomic replacement.
		newObjectKey, err := GenerateObjectKey()
		if err != nil {
			return err
		}
		if err := s.encryptAndUpload(ctx, path, info.Size(), newObjectKey); err != nil {
			return fmt.Errorf("failed to push %s: %w", relSlash, err)
		}
		if exists && existing.ObjectKey != "" {
			obsoleteKeys = append(obsoleteKeys, existing.ObjectKey)
		}

		manifest.Files[relSlash] = FileEntry{
			ObjectKey: newObjectKey,
			SHA256:    hash,
			Size:      info.Size(),
			ModTime:   info.ModTime().Unix(),
			SyncedAt:  time.Now().UTC(),
		}
		stats.Uploaded++
		slog.Info("Uploaded encrypted file", "file", relSlash, "objectKey", newObjectKey)
		return nil
	})
	if err != nil {
		return stats, err
	}

	// Queue remote blobs for files deleted locally since the last sync.
	for relSlash, entry := range manifest.Files {
		if !seen[relSlash] {
			if entry.ObjectKey != "" {
				obsoleteKeys = append(obsoleteKeys, entry.ObjectKey)
			}
			delete(manifest.Files, relSlash)
			stats.Deleted++
			slog.Info("Removed deleted file from vault", "file", relSlash, "objectKey", entry.ObjectKey)
		}
	}

	// Upload encrypted manifest before deleting superseded blobs for crash safety.
	if stats.Uploaded > 0 || stats.Deleted > 0 || (!hasRemote && len(manifest.Files) > 0) {
		manifest.UpdatedAt = time.Now().UTC()
		if err := s.saveRemoteManifest(ctx, manifest); err != nil {
			return stats, fmt.Errorf("failed to upload encrypted manifest: %w", err)
		}
		for _, oldKey := range obsoleteKeys {
			if err := s.provider.Delete(ctx, oldKey); err != nil {
				slog.Warn("Failed to remove obsolete remote object", "objectKey", oldKey, "error", err)
			}
		}
		if err := SaveManifest(s.statePath, manifest); err != nil {
			return stats, fmt.Errorf("failed to save local sync state: %w", err)
		}
	}

	return stats, nil
}

// Pull downloads the encrypted remote manifest and restores any missing or changed files locally.
func (s *Syncer) Pull(ctx context.Context, localDir string) (SyncStats, error) {
	var stats SyncStats

	if err := os.MkdirAll(localDir, 0700); err != nil {
		return stats, fmt.Errorf("failed to create sync directory: %w", err)
	}

	manifest, hasRemote, err := s.loadRemoteManifest(ctx)
	if err != nil {
		return stats, fmt.Errorf("failed to load remote manifest: %w", err)
	}

	// Backward-compatible fallback when pulling from a pre-manifest bucket.
	if !hasRemote {
		return s.pullLegacy(ctx, localDir)
	}

	cleanBase := filepath.Clean(localDir)
	paths := make([]string, 0, len(manifest.Files))
	for p := range manifest.Files {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	for _, relSlash := range paths {
		entry := manifest.Files[relSlash]
		destPath := filepath.Clean(filepath.Join(cleanBase, filepath.FromSlash(relSlash)))

		// Block directory traversal attempts from untrusted manifest entries.
		if destPath != cleanBase && !strings.HasPrefix(destPath, cleanBase+string(os.PathSeparator)) {
			return stats, fmt.Errorf("unsafe manifest path: %s", relSlash)
		}

		// Skip download if local file already matches the manifest SHA-256.
		if localHash, err := HashFile(destPath); err == nil && localHash == entry.SHA256 {
			slog.Info("Skipping up-to-date local file", "file", relSlash)
			stats.Skipped++
			continue
		}

		if err := s.downloadAndDecrypt(ctx, entry.ObjectKey, destPath); err != nil {
			return stats, fmt.Errorf("failed to pull %s (%s): %w", relSlash, entry.ObjectKey, err)
		}

		stats.Downloaded++
		slog.Info("Downloaded and decrypted file", "file", relSlash, "objectKey", entry.ObjectKey)
	}

	if err := SaveManifest(s.statePath, manifest); err != nil {
		return stats, fmt.Errorf("failed to save local sync state: %w", err)
	}
	return stats, nil
}

// ListDecrypted decrypts the remote manifest and returns sorted logical file entries.
func (s *Syncer) ListDecrypted(ctx context.Context) ([]DecryptedEntry, bool, error) {
	manifest, hasRemote, err := s.loadRemoteManifest(ctx)
	if err != nil {
		return nil, false, err
	}
	if !hasRemote {
		return nil, false, nil
	}

	entries := make([]DecryptedEntry, 0, len(manifest.Files))
	for relSlash, entry := range manifest.Files {
		entries = append(entries, DecryptedEntry{
			Path:      relSlash,
			ObjectKey: entry.ObjectKey,
			Size:      entry.Size,
			SyncedAt:  entry.SyncedAt,
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Path < entries[j].Path
	})
	return entries, true, nil
}

// loadRemoteManifest fetches and decrypts manifest.zkv if present in the storage backend.
func (s *Syncer) loadRemoteManifest(ctx context.Context) (*Manifest, bool, error) {
	exists, err := s.remoteObjectExists(ctx, s.manifestKey)
	if err != nil {
		return nil, false, err
	}
	if !exists {
		return NewManifest(), false, nil
	}

	rc, err := s.provider.Get(ctx, s.manifestKey)
	if err != nil {
		return nil, false, err
	}
	defer rc.Close()

	ciphertext, err := io.ReadAll(rc)
	if err != nil {
		return nil, false, err
	}

	manifest, err := DecryptManifest(ctx, s.vaultKey, ciphertext, s.pool)
	if err != nil {
		return nil, false, err
	}
	return manifest, true, nil
}

// saveRemoteManifest encrypts and uploads manifest.zkv to the storage backend.
func (s *Syncer) saveRemoteManifest(ctx context.Context, manifest *Manifest) error {
	ciphertext, err := EncryptManifest(ctx, s.vaultKey, manifest, s.cfg.ChunkSizeSmall, s.cfg.DefaultCipherSuite, s.pool)
	if err != nil {
		return err
	}
	return s.provider.Put(ctx, s.manifestKey, bytes.NewReader(ciphertext), int64(len(ciphertext)))
}

// remoteObjectExists checks via backend-agnostic List whether a key exists remotely.
func (s *Syncer) remoteObjectExists(ctx context.Context, targetKey string) (bool, error) {
	keys, err := s.provider.List(ctx, "")
	if err != nil {
		return false, err
	}
	for _, key := range keys {
		normalized := strings.TrimPrefix(filepath.ToSlash(key), "./")
		if normalized == targetKey {
			return true, nil
		}
	}
	return false, nil
}

// pullLegacy restores plain-named .zkv objects when no encrypted manifest exists yet.
func (s *Syncer) pullLegacy(ctx context.Context, localDir string) (SyncStats, error) {
	var stats SyncStats
	keys, err := s.provider.List(ctx, "")
	if err != nil {
		return stats, fmt.Errorf("failed to list remote objects: %w", err)
	}

	cleanBase := filepath.Clean(localDir)
	for _, key := range keys {
		if !strings.HasSuffix(key, ".zkv") || key == s.manifestKey {
			continue
		}

		relSlash := strings.TrimSuffix(filepath.ToSlash(key), ".zkv")
		destPath := filepath.Clean(filepath.Join(cleanBase, filepath.FromSlash(relSlash)))
		if destPath != cleanBase && !strings.HasPrefix(destPath, cleanBase+string(os.PathSeparator)) {
			return stats, fmt.Errorf("unsafe remote key path: %s", key)
		}

		if err := s.downloadAndDecrypt(ctx, key, destPath); err != nil {
			return stats, fmt.Errorf("failed to pull %s: %w", key, err)
		}
		stats.Downloaded++
		slog.Info("Downloaded legacy encrypted file", "remoteKey", key, "file", relSlash)
	}
	return stats, nil
}

// encryptAndUpload stages an encrypted .zkv temp file, streams it to storage, and removes the temp file.
func (s *Syncer) encryptAndUpload(ctx context.Context, srcPath string, origSize int64, remoteKey string) error {
	inFile, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer inFile.Close()

	tmpFile, err := os.CreateTemp(s.cfg.VaultTempPath, "zkv-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	defer func() {
		tmpFile.Close()
		os.Remove(tmpPath)
	}()

	chunkSize := s.cfg.ChunkSizeSmall
	if uint64(origSize) > s.cfg.LargeFileThreshold {
		chunkSize = s.cfg.ChunkSizeLarge
	}

	if err := v1.EncryptFile(ctx, s.vaultKey, inFile, tmpFile, origSize, chunkSize, s.cfg.DefaultCipherSuite, s.pool); err != nil {
		return err
	}

	encStat, err := tmpFile.Stat()
	if err != nil {
		return err
	}
	if _, err := tmpFile.Seek(0, io.SeekStart); err != nil {
		return err
	}

	return s.provider.Put(ctx, remoteKey, tmpFile, encStat.Size())
}

// downloadAndDecrypt streams a remote .zkv object into a temporary file and atomically swaps it into place.
func (s *Syncer) downloadAndDecrypt(ctx context.Context, remoteKey string, destPath string) error {
	if err := os.MkdirAll(filepath.Dir(destPath), 0700); err != nil {
		return err
	}

	rc, err := s.provider.Get(ctx, remoteKey)
	if err != nil {
		return err
	}
	defer rc.Close()

	tmpPath := destPath + ".truesync.tmp"
	outFile, err := os.Create(tmpPath)
	if err != nil {
		return err
	}

	if err := v1.DecryptFile(ctx, s.vaultKey, rc, outFile, s.pool); err != nil {
		outFile.Close()
		os.Remove(tmpPath)
		return err
	}
	if err := outFile.Close(); err != nil {
		os.Remove(tmpPath)
		return err
	}

	return os.Rename(tmpPath, destPath)
}

// ListRemote retrieves raw opaque keys and encrypted byte sizes from the active storage backend.
func ListRemote(ctx context.Context, provider providers.Provider) ([]providers.ObjectInfo, error) {
	keys, err := provider.List(ctx, "")
	if err != nil {
		return nil, err
	}

	sort.Strings(keys)
	items := make([]providers.ObjectInfo, 0, len(keys))
	for _, key := range keys {
		info, err := provider.Stat(ctx, key)
		if err != nil {
			return nil, err
		}
		items = append(items, info)
	}
	return items, nil
}
