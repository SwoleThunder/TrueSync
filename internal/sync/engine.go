package sync

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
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
	Skipped    int
}

// Syncer coordinates zero-knowledge encryption, delta tracking, and cloud transfers.
type Syncer struct {
	cfg       *config.Config
	provider  providers.Provider
	vaultKey  []byte
	pool      *engine.Pool
	statePath string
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
	return &Syncer{
		cfg:       cfg,
		provider:  provider,
		vaultKey:  vaultKey,
		pool:      pool,
		statePath: filepath.Join(cfg.VaultStoragePath, "sync-state.json"),
	}
}

// Push scans localDir, encrypts new or modified files into ZKV1 blobs, and uploads them.
func (s *Syncer) Push(ctx context.Context, localDir string) (SyncStats, error) {
	var stats SyncStats

	if _, err := os.Stat(localDir); err != nil {
		return stats, fmt.Errorf("sync directory not accessible: %w", err)
	}
	if err := os.MkdirAll(s.cfg.VaultTempPath, 0700); err != nil {
		return stats, fmt.Errorf("failed to prepare temp directory: %w", err)
	}

	manifest, err := LoadManifest(s.statePath)
	if err != nil {
		return stats, fmt.Errorf("failed to load sync state: %w", err)
	}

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
		remoteKey := relSlash + ".zkv"

		hash, err := HashFile(path)
		if err != nil {
			return err
		}

		if existing, ok := manifest.Files[relSlash]; ok && existing.SHA256 == hash {
			slog.Info("Skipping unchanged file", "file", relSlash)
			stats.Skipped++
			return nil
		}

		if err := s.encryptAndUpload(ctx, path, info.Size(), remoteKey); err != nil {
			return fmt.Errorf("failed to push %s: %w", relSlash, err)
		}

		manifest.Files[relSlash] = FileEntry{
			SHA256:    hash,
			Size:      info.Size(),
			ModTime:   info.ModTime().Unix(),
			RemoteKey: remoteKey,
			SyncedAt:  time.Now().UTC(),
		}
		stats.Uploaded++
		slog.Info("Uploaded encrypted file", "file", relSlash, "remoteKey", remoteKey)
		return nil
	})
	if err != nil {
		return stats, err
	}

	if err := SaveManifest(s.statePath, manifest); err != nil {
		return stats, fmt.Errorf("failed to save sync state: %w", err)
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

// Pull downloads all remote .zkv objects and decrypts them into localDir.
func (s *Syncer) Pull(ctx context.Context, localDir string) (SyncStats, error) {
	var stats SyncStats

	if err := os.MkdirAll(localDir, 0700); err != nil {
		return stats, fmt.Errorf("failed to create sync directory: %w", err)
	}

	manifest, err := LoadManifest(s.statePath)
	if err != nil {
		return stats, fmt.Errorf("failed to load sync state: %w", err)
	}

	keys, err := s.provider.List(ctx, "")
	if err != nil {
		return stats, fmt.Errorf("failed to list remote objects: %w", err)
	}

	cleanBase := filepath.Clean(localDir)
	for _, key := range keys {
		if !strings.HasSuffix(key, ".zkv") {
			continue
		}

		relSlash := strings.TrimSuffix(filepath.ToSlash(key), ".zkv")
		destPath := filepath.Clean(filepath.Join(cleanBase, filepath.FromSlash(relSlash)))

		// Block directory traversal attempts from untrusted remote keys.
		if destPath != cleanBase && !strings.HasPrefix(destPath, cleanBase+string(os.PathSeparator)) {
			return stats, fmt.Errorf("unsafe remote key path: %s", key)
		}

		if err := s.downloadAndDecrypt(ctx, key, destPath); err != nil {
			return stats, fmt.Errorf("failed to pull %s: %w", key, err)
		}

		info, err := os.Stat(destPath)
		if err != nil {
			return stats, err
		}
		hash, err := HashFile(destPath)
		if err != nil {
			return stats, err
		}

		manifest.Files[relSlash] = FileEntry{
			SHA256:    hash,
			Size:      info.Size(),
			ModTime:   info.ModTime().Unix(),
			RemoteKey: key,
			SyncedAt:  time.Now().UTC(),
		}
		stats.Downloaded++
		slog.Info("Downloaded and decrypted file", "remoteKey", key, "file", relSlash)
	}

	if err := SaveManifest(s.statePath, manifest); err != nil {
		return stats, fmt.Errorf("failed to save sync state: %w", err)
	}
	return stats, nil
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

// ListRemote retrieves keys and encrypted byte sizes from the active storage backend.
func ListRemote(ctx context.Context, provider providers.Provider) ([]providers.ObjectInfo, error) {
	keys, err := provider.List(ctx, "")
	if err != nil {
		return nil, err
	}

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
