package sync

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"strings"
	"time"

	"github.com/zkvault/vault/internal/crypto/v1"
)

// RawObjectInspection proves a remote blob is stored as ZKV1 ciphertext on the backend.
type RawObjectInspection struct {
	Path          string `json:"path"`
	ObjectKey     string `json:"object_key"`
	Magic         string `json:"magic"`
	FormatVersion uint16 `json:"format_version"`
	CipherSuite   uint8  `json:"cipher_suite"`
	CipherName    string `json:"cipher_name"`
	ChunkSize     uint32 `json:"chunk_size"`
	PlaintextSize uint64 `json:"plaintext_size"`
	EncryptedSize int64  `json:"encrypted_size"`
	VerifiedZKV1  bool   `json:"verified_zkv1"`
	RawHeaderHex  string `json:"raw_header_hex"`
}

// CleanRelPath normalizes a logical vault path and blocks directory traversal.
func CleanRelPath(raw string) (string, error) {
	replaced := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	cleaned := strings.TrimPrefix(path.Clean("/"+replaced), "/")
	if cleaned == "" || cleaned == "." || strings.HasPrefix(cleaned, "..") {
		return "", fmt.Errorf("invalid vault path: %q", raw)
	}
	return cleaned, nil
}

// createTempFile opens a writable temp file in VaultTempPath with automatic fallback to os.TempDir.
func (s *Syncer) createTempFile(pattern string) (*os.File, error) {
	if s.cfg.VaultTempPath != "" {
		if err := os.MkdirAll(s.cfg.VaultTempPath, 0700); err == nil {
			if f, err := os.CreateTemp(s.cfg.VaultTempPath, pattern); err == nil {
				return f, nil
			}
		}
	}
	return os.CreateTemp("", pattern)
}

// ensureParentDirs records all parent directory segments of relPath in manifest.Dirs.
func ensureParentDirs(m *Manifest, relPath string, ts time.Time) {
	if m.Dirs == nil {
		m.Dirs = make(map[string]time.Time)
	}
	dir := path.Dir(relPath)
	for dir != "." && dir != "/" && dir != "" {
		if _, exists := m.Dirs[dir]; !exists {
			m.Dirs[dir] = ts
		}
		dir = path.Dir(dir)
	}
}

// ManifestSnapshot returns the current remote manifest, reusing the cached copy if the remote ETag is unchanged.
func (s *Syncer) ManifestSnapshot(ctx context.Context) (*Manifest, error) {
	manifest, _, err := s.loadRemoteManifestCachedByETag(ctx)
	if err != nil {
		return nil, err
	}
	return manifest, nil
}

// StatEntry returns the manifest FileEntry for relPath without downloading the blob.
func (s *Syncer) StatEntry(ctx context.Context, relPath string) (FileEntry, error) {
	cleanPath, err := CleanRelPath(relPath)
	if err != nil {
		return FileEntry{}, err
	}
	return s.statEntryFast(ctx, cleanPath)
}

// OpenRangeReader opens a seekable, chunk-on-demand ZKV1 reader backed by provider.GetRange()
// and the shared bounded ChunkCache with lazy sequential read-ahead for high-bitrate streaming.
func (s *Syncer) OpenRangeReader(ctx context.Context, entry FileEntry) (*v1.RangeReader, error) {
	fetcher := func(fetchCtx context.Context, start, end int64) (io.ReadCloser, error) {
		return s.provider.GetRange(fetchCtx, entry.ObjectKey, start, end)
	}
	rr, err := v1.OpenRangeReaderWithCache(ctx, s.vaultKey, entry.ObjectKey, s.streamCache, fetcher)
	if err != nil {
		return nil, err
	}
	rr.SetReadahead(s.cfg.StreamReadaheadChunks)
	return rr, nil
}

// OpenPathRangeReader resolves relPath in manifest.zkv and opens a random-access ZKV1 reader.
func (s *Syncer) OpenPathRangeReader(ctx context.Context, relPath string) (*v1.RangeReader, FileEntry, error) {
	entry, err := s.StatEntry(ctx, relPath)
	if err != nil {
		return nil, FileEntry{}, err
	}
	rr, err := s.OpenRangeReader(ctx, entry)
	if err != nil {
		return nil, FileEntry{}, err
	}
	return rr, entry, nil
}

// CreateDir persists a directory (and any missing parents) inside the encrypted manifest.
func (s *Syncer) CreateDir(ctx context.Context, relPath string) error {
	cleanPath, err := CleanRelPath(relPath)
	if err != nil {
		return err
	}

	manifest, _, err := s.loadRemoteManifest(ctx)
	if err != nil {
		return err
	}

	parts := strings.Split(cleanPath, "/")
	accum := ""
	for _, seg := range parts {
		if accum == "" {
			accum = seg
		} else {
			accum += "/" + seg
		}
		if _, isFile := manifest.Files[accum]; isFile {
			return fmt.Errorf("path %q conflicts with an existing file", accum)
		}
	}

	now := time.Now().UTC()
	ensureParentDirs(manifest, cleanPath, now)
	if _, exists := manifest.Dirs[cleanPath]; !exists {
		manifest.Dirs[cleanPath] = now
	}
	manifest.UpdatedAt = now

	if err := s.saveRemoteManifest(ctx, manifest); err != nil {
		return fmt.Errorf("failed to persist directory in manifest: %w", err)
	}

	slog.Info("Created vault directory", "dir", cleanPath)
	return nil
}

// GetBytes downloads and decrypts a single vault file strictly in memory.
func (s *Syncer) GetBytes(ctx context.Context, relPath string) ([]byte, FileEntry, error) {
	entry, err := s.StatEntry(ctx, relPath)
	if err != nil {
		return nil, FileEntry{}, err
	}
	data, err := s.DecryptObjectBytes(ctx, entry)
	if err != nil {
		return nil, FileEntry{}, err
	}
	return data, entry, nil
}

// DecryptObjectBytes decrypts an already-resolved FileEntry strictly in memory.
func (s *Syncer) DecryptObjectBytes(ctx context.Context, entry FileEntry) ([]byte, error) {
	rc, err := s.provider.Get(ctx, entry.ObjectKey)
	if err != nil {
		return nil, err
	}
	defer rc.Close()

	var plainBuf bytes.Buffer
	if entry.Size > 0 {
		plainBuf.Grow(int(entry.Size))
	}
	if err := v1.DecryptFile(ctx, s.vaultKey, rc, &plainBuf, s.pool); err != nil {
		return nil, fmt.Errorf("failed to decrypt object %s: %w", entry.ObjectKey, err)
	}
	return plainBuf.Bytes(), nil
}

// EncryptAndUploadStream encrypts an arbitrary-size stream into an opaque S3 object without holding RAM.
func (s *Syncer) EncryptAndUploadStream(ctx context.Context, r io.Reader, origSize int64) (FileEntry, error) {
	srcReader := r
	if origSize < 0 {
		spoolFile, err := s.createTempFile("zkv-in-*.tmp")
		if err != nil {
			return FileEntry{}, fmt.Errorf("failed to create upload staging file: %w", err)
		}
		spoolPath := spoolFile.Name()
		defer func() {
			_ = spoolFile.Close()
			_ = os.Remove(spoolPath)
		}()

		n, err := io.Copy(spoolFile, r)
		if err != nil {
			return FileEntry{}, fmt.Errorf("failed reading upload stream: %w", err)
		}
		if _, err := spoolFile.Seek(0, io.SeekStart); err != nil {
			return FileEntry{}, err
		}
		origSize = n
		srcReader = spoolFile
	}

	newKey, err := GenerateObjectKey()
	if err != nil {
		return FileEntry{}, err
	}

	encFile, err := s.createTempFile("zkv-enc-*.tmp")
	if err != nil {
		return FileEntry{}, fmt.Errorf("failed to create encrypted staging file: %w", err)
	}
	encPath := encFile.Name()
	defer func() {
		_ = encFile.Close()
		_ = os.Remove(encPath)
	}()

	chunkSize := s.cfg.ChunkSizeSmall
	if uint64(origSize) > s.cfg.LargeFileThreshold {
		chunkSize = s.cfg.ChunkSizeLarge
	}

	hasher := sha256.New()
	cw := &countingWriter{w: hasher}
	tee := io.TeeReader(srcReader, cw)

	if err := v1.EncryptFile(ctx, s.vaultKey, tee, encFile, origSize, chunkSize, s.cfg.DefaultCipherSuite, s.pool); err != nil {
		return FileEntry{}, fmt.Errorf("failed to encrypt stream: %w", err)
	}
	if cw.n != origSize {
		return FileEntry{}, fmt.Errorf("incomplete upload: expected %d bytes, received %d bytes", origSize, cw.n)
	}

	encStat, err := encFile.Stat()
	if err != nil {
		return FileEntry{}, err
	}
	if _, err := encFile.Seek(0, io.SeekStart); err != nil {
		return FileEntry{}, err
	}

	if err := s.provider.Put(ctx, newKey, encFile, encStat.Size()); err != nil {
		return FileEntry{}, fmt.Errorf("failed to upload encrypted object: %w", err)
	}

	now := time.Now().UTC()
	return FileEntry{
		ObjectKey: newKey,
		SHA256:    hex.EncodeToString(hasher.Sum(nil)),
		Size:      origSize,
		ModTime:   now.Unix(),
		SyncedAt:  now,
	}, nil
}

// CommitUploadedEntry atomically records an uploaded blob in manifest.zkv and archives previous versions.
func (s *Syncer) CommitUploadedEntry(ctx context.Context, relPath string, entry FileEntry) (string, error) {
	cleanPath, err := CleanRelPath(relPath)
	if err != nil {
		_ = s.provider.Delete(ctx, entry.ObjectKey)
		return "", err
	}

	manifest, _, err := s.loadRemoteManifest(ctx)
	if err != nil {
		_ = s.provider.Delete(ctx, entry.ObjectKey)
		return "", err
	}

	if _, isDir := manifest.Dirs[cleanPath]; isDir {
		_ = s.provider.Delete(ctx, entry.ObjectKey)
		return "", fmt.Errorf("cannot overwrite directory %q with a file", cleanPath)
	}
	dirPrefix := cleanPath + "/"
	for p := range manifest.Files {
		if strings.HasPrefix(p, dirPrefix) {
			_ = s.provider.Delete(ctx, entry.ObjectKey)
			return "", fmt.Errorf("cannot overwrite directory %q with a file", cleanPath)
		}
	}

	now := time.Now().UTC()
	var prunedKeys []string
	if existing, exists := manifest.Files[cleanPath]; exists && existing.ObjectKey != "" && existing.ObjectKey != entry.ObjectKey {
		if existing.SHA256 == entry.SHA256 {
			prunedKeys = append(prunedKeys, existing.ObjectKey)
		} else {
			prunedKeys = archiveVersionLocked(manifest, cleanPath, existing, now)
		}
	}

	ensureParentDirs(manifest, cleanPath, now)
	manifest.Files[cleanPath] = entry
	manifest.UpdatedAt = now

	if err := s.saveRemoteManifest(ctx, manifest); err != nil {
		_ = s.provider.Delete(ctx, entry.ObjectKey)
		return "", fmt.Errorf("failed to update remote manifest: %w", err)
	}

	refs := collectReferencedKeys(manifest, s.manifestKey)
	for _, oldKey := range prunedKeys {
		if !refs[oldKey] {
			if s.streamCache != nil {
				s.streamCache.EvictObject(oldKey)
			}
			if err := s.provider.Delete(ctx, oldKey); err != nil {
				slog.Warn("Failed to remove pruned remote object", "objectKey", oldKey, "error", err)
			}
		}
	}

	slog.Info("Stored encrypted file", "file", cleanPath, "objectKey", entry.ObjectKey, "size", entry.Size)
	return cleanPath, nil
}

// PutBytes encrypts an in-memory byte slice, uploads it, and updates manifest.zkv.
func (s *Syncer) PutBytes(ctx context.Context, relPath string, data []byte) (FileEntry, error) {
	entry, err := s.EncryptAndUploadStream(ctx, bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return FileEntry{}, err
	}
	if _, err := s.CommitUploadedEntry(ctx, relPath, entry); err != nil {
		return FileEntry{}, err
	}
	return entry, nil
}

// DeletePath soft-deletes a file or folder subtree into encrypted Trash.
func (s *Syncer) DeletePath(ctx context.Context, relPath string) (int, error) {
	return s.SoftDeletePath(ctx, relPath)
}

// RenamePath renames or moves a file or directory inside manifest.zkv instantaneously without re-encrypting blobs.
func (s *Syncer) RenamePath(ctx context.Context, oldPath, newPath string) error {
	oldClean, err := CleanRelPath(oldPath)
	if err != nil {
		return err
	}
	newClean, err := CleanRelPath(newPath)
	if err != nil {
		return err
	}
	if oldClean == newClean {
		return nil
	}
	if strings.HasPrefix(newClean, oldClean+"/") {
		return fmt.Errorf("cannot move %q inside itself", oldClean)
	}

	manifest, hasRemote, err := s.loadRemoteManifest(ctx)
	if err != nil {
		return err
	}
	if !hasRemote {
		return os.ErrNotExist
	}

	var obsoleteKeys []string
	moved := false
	now := time.Now().UTC()

	if entry, ok := manifest.Files[oldClean]; ok {
		if _, isDir := manifest.Dirs[newClean]; isDir {
			return fmt.Errorf("destination %q is an existing directory", newClean)
		}
		if prev, exists := manifest.Files[newClean]; exists && prev.ObjectKey != "" && prev.ObjectKey != entry.ObjectKey {
			obsoleteKeys = append(obsoleteKeys, prev.ObjectKey)
		}
		delete(manifest.Files, oldClean)
		ensureParentDirs(manifest, newClean, now)
		manifest.Files[newClean] = entry
		if manifest.Favorites[oldClean] {
			delete(manifest.Favorites, oldClean)
			manifest.Favorites[newClean] = true
		}
		if vers, hasVers := manifest.Versions[oldClean]; hasVers {
			delete(manifest.Versions, oldClean)
			manifest.Versions[newClean] = vers
		}
		moved = true
	} else {
		oldPrefix := oldClean + "/"
		remappedFiles := make(map[string]FileEntry)
		var oldFileKeys []string
		for p, entry := range manifest.Files {
			if strings.HasPrefix(p, oldPrefix) {
				target := newClean + "/" + strings.TrimPrefix(p, oldPrefix)
				remappedFiles[target] = entry
				oldFileKeys = append(oldFileKeys, p)
				moved = true
			}
		}

		remappedDirs := make(map[string]time.Time)
		var oldDirKeys []string
		for d, ts := range manifest.Dirs {
			if d == oldClean {
				remappedDirs[newClean] = ts
				oldDirKeys = append(oldDirKeys, d)
				moved = true
			} else if strings.HasPrefix(d, oldPrefix) {
				target := newClean + "/" + strings.TrimPrefix(d, oldPrefix)
				remappedDirs[target] = ts
				oldDirKeys = append(oldDirKeys, d)
				moved = true
			}
		}

		if moved {
			for _, k := range oldFileKeys {
				delete(manifest.Files, k)
			}
			for _, d := range oldDirKeys {
				delete(manifest.Dirs, d)
			}
			ensureParentDirs(manifest, newClean, now)
			if _, exists := remappedDirs[newClean]; !exists {
				remappedDirs[newClean] = now
			}
			for d, ts := range remappedDirs {
				manifest.Dirs[d] = ts
			}
			for target, entry := range remappedFiles {
				if prev, exists := manifest.Files[target]; exists && prev.ObjectKey != "" && prev.ObjectKey != entry.ObjectKey {
					obsoleteKeys = append(obsoleteKeys, prev.ObjectKey)
				}
				manifest.Files[target] = entry
			}

			remappedFavs := make(map[string]bool)
			for fav := range manifest.Favorites {
				if fav == oldClean {
					remappedFavs[newClean] = true
					delete(manifest.Favorites, fav)
				} else if strings.HasPrefix(fav, oldPrefix) {
					remappedFavs[newClean+"/"+strings.TrimPrefix(fav, oldPrefix)] = true
					delete(manifest.Favorites, fav)
				}
			}
			for fav := range remappedFavs {
				manifest.Favorites[fav] = true
			}

			remappedVers := make(map[string][]VersionEntry)
			for vp, vlist := range manifest.Versions {
				if strings.HasPrefix(vp, oldPrefix) {
					remappedVers[newClean+"/"+strings.TrimPrefix(vp, oldPrefix)] = vlist
					delete(manifest.Versions, vp)
				}
			}
			for vp, vlist := range remappedVers {
				manifest.Versions[vp] = vlist
			}
		}
	}

	if !moved {
		return os.ErrNotExist
	}

	manifest.UpdatedAt = now
	if err := s.saveRemoteManifest(ctx, manifest); err != nil {
		return fmt.Errorf("failed to commit rename to manifest: %w", err)
	}
	refs := collectReferencedKeys(manifest, s.manifestKey)
	for _, key := range obsoleteKeys {
		if !refs[key] {
			if s.streamCache != nil {
				s.streamCache.EvictObject(key)
			}
			if err := s.provider.Delete(ctx, key); err != nil {
				slog.Warn("Failed to clean overwritten object after rename", "objectKey", key, "error", err)
			}
		}
	}

	slog.Info("Renamed vault path", "from", oldClean, "to", newClean)
	return nil
}

// CopyPath duplicates a file or folder subtree into dstPath by cloning encrypted blobs under fresh opaque keys.
func (s *Syncer) CopyPath(ctx context.Context, srcPath, dstPath string) error {
	srcClean, err := CleanRelPath(srcPath)
	if err != nil {
		return err
	}
	dstClean, err := CleanRelPath(dstPath)
	if err != nil {
		return err
	}
	if srcClean == dstClean {
		return fmt.Errorf("source and destination paths are identical")
	}
	if strings.HasPrefix(dstClean, srcClean+"/") {
		return fmt.Errorf("cannot copy %q inside itself", srcClean)
	}

	manifest, hasRemote, err := s.loadRemoteManifest(ctx)
	if err != nil {
		return err
	}
	if !hasRemote {
		return os.ErrNotExist
	}

	now := time.Now().UTC()
	var createdKeys []string
	var obsoleteKeys []string
	rollback := func() {
		for _, k := range createdKeys {
			_ = s.provider.Delete(ctx, k)
		}
	}

	cloneBlob := func(srcObjKey string) (string, error) {
		info, err := s.provider.Stat(ctx, srcObjKey)
		if err != nil {
			return "", err
		}
		rc, err := s.provider.Get(ctx, srcObjKey)
		if err != nil {
			return "", err
		}
		defer rc.Close()

		newKey, err := GenerateObjectKey()
		if err != nil {
			return "", err
		}
		if err := s.provider.Put(ctx, newKey, rc, info.Size); err != nil {
			return "", err
		}
		createdKeys = append(createdKeys, newKey)
		return newKey, nil
	}

	copied := false
	if entry, ok := manifest.Files[srcClean]; ok {
		if _, isDir := manifest.Dirs[dstClean]; isDir {
			return fmt.Errorf("destination %q is an existing directory", dstClean)
		}
		newKey, err := cloneBlob(entry.ObjectKey)
		if err != nil {
			rollback()
			return fmt.Errorf("failed to clone encrypted object: %w", err)
		}
		if prev, exists := manifest.Files[dstClean]; exists && prev.ObjectKey != "" {
			obsoleteKeys = append(obsoleteKeys, prev.ObjectKey)
		}
		ensureParentDirs(manifest, dstClean, now)
		cloned := entry
		cloned.ObjectKey = newKey
		cloned.SyncedAt = now
		manifest.Files[dstClean] = cloned
		copied = true
	} else {
		srcPrefix := srcClean + "/"
		newFiles := make(map[string]FileEntry)
		newDirs := make(map[string]time.Time)

		if _, exists := manifest.Dirs[srcClean]; exists {
			newDirs[dstClean] = now
			copied = true
		}
		for d := range manifest.Dirs {
			if strings.HasPrefix(d, srcPrefix) {
				newDirs[dstClean+"/"+strings.TrimPrefix(d, srcPrefix)] = now
				copied = true
			}
		}
		for p, entry := range manifest.Files {
			if strings.HasPrefix(p, srcPrefix) {
				target := dstClean + "/" + strings.TrimPrefix(p, srcPrefix)
				newKey, err := cloneBlob(entry.ObjectKey)
				if err != nil {
					rollback()
					return fmt.Errorf("failed to clone encrypted object for %s: %w", p, err)
				}
				cloned := entry
				cloned.ObjectKey = newKey
				cloned.SyncedAt = now
				newFiles[target] = cloned
				copied = true
			}
		}

		if copied {
			ensureParentDirs(manifest, dstClean, now)
			manifest.Dirs[dstClean] = now
			for d, ts := range newDirs {
				manifest.Dirs[d] = ts
			}
			for target, entry := range newFiles {
				if prev, exists := manifest.Files[target]; exists && prev.ObjectKey != "" {
					obsoleteKeys = append(obsoleteKeys, prev.ObjectKey)
				}
				ensureParentDirs(manifest, target, now)
				manifest.Files[target] = entry
			}
		}
	}

	if !copied {
		return os.ErrNotExist
	}

	manifest.UpdatedAt = now
	if err := s.saveRemoteManifest(ctx, manifest); err != nil {
		rollback()
		return fmt.Errorf("failed to commit copy to manifest: %w", err)
	}
	refs := collectReferencedKeys(manifest, s.manifestKey)
	for _, k := range obsoleteKeys {
		if !refs[k] {
			if s.streamCache != nil {
				s.streamCache.EvictObject(k)
			}
			if err := s.provider.Delete(ctx, k); err != nil {
				slog.Warn("Failed to clean overwritten object after copy", "objectKey", k, "error", err)
			}
		}
	}

	slog.Info("Copied vault path", "from", srcClean, "to", dstClean)
	return nil
}

// SetFavorite marks or unmarks a file or directory as a favorite in manifest.zkv.
func (s *Syncer) SetFavorite(ctx context.Context, relPath string, favorite bool) (bool, error) {
	cleanPath, err := CleanRelPath(relPath)
	if err != nil {
		return false, err
	}

	manifest, hasRemote, err := s.loadRemoteManifest(ctx)
	if err != nil {
		return false, err
	}
	if !hasRemote {
		return false, os.ErrNotExist
	}

	_, isFile := manifest.Files[cleanPath]
	_, isDir := manifest.Dirs[cleanPath]
	if !isFile && !isDir {
		prefix := cleanPath + "/"
		for p := range manifest.Files {
			if strings.HasPrefix(p, prefix) {
				isDir = true
				break
			}
		}
	}
	if !isFile && !isDir {
		return false, os.ErrNotExist
	}

	if manifest.Favorites == nil {
		manifest.Favorites = make(map[string]bool)
	}
	if favorite {
		manifest.Favorites[cleanPath] = true
	} else {
		delete(manifest.Favorites, cleanPath)
	}
	manifest.UpdatedAt = time.Now().UTC()

	if err := s.saveRemoteManifest(ctx, manifest); err != nil {
		return false, fmt.Errorf("failed to update favorites in manifest: %w", err)
	}
	return favorite, nil
}

// InspectRawHeader reads the first 64 raw bytes directly from the storage backend without decrypting.
func (s *Syncer) InspectRawHeader(ctx context.Context, relPath string) (RawObjectInspection, error) {
	cleanPath, err := CleanRelPath(relPath)
	if err != nil {
		return RawObjectInspection{}, err
	}

	entry, err := s.StatEntry(ctx, cleanPath)
	if err != nil {
		return RawObjectInspection{}, err
	}

	statInfo, err := s.provider.Stat(ctx, entry.ObjectKey)
	if err != nil {
		return RawObjectInspection{}, err
	}

	var raw []byte
	rc, err := s.provider.GetRange(ctx, entry.ObjectKey, 0, 63)
	if err != nil {
		rc, err = s.provider.Get(ctx, entry.ObjectKey)
		if err != nil {
			return RawObjectInspection{}, err
		}
		raw, err = io.ReadAll(io.LimitReader(rc, 64))
		_ = rc.Close()
		if err != nil {
			return RawObjectInspection{}, err
		}
	} else {
		raw, err = io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			return RawObjectInspection{}, err
		}
	}

	insp := RawObjectInspection{
		Path:          cleanPath,
		ObjectKey:     entry.ObjectKey,
		EncryptedSize: statInfo.Size,
		RawHeaderHex:  hex.Dump(raw),
	}

	if len(raw) >= 20 {
		insp.Magic = string(raw[0:4])
		insp.FormatVersion = binary.BigEndian.Uint16(raw[4:6])
		insp.CipherSuite = raw[6]
		insp.ChunkSize = binary.BigEndian.Uint32(raw[8:12])
		insp.PlaintextSize = binary.BigEndian.Uint64(raw[12:20])
		insp.VerifiedZKV1 = insp.Magic == "ZKV1" && insp.FormatVersion == 1
		switch insp.CipherSuite {
		case v1.CipherAESGCM:
			insp.CipherName = "AES-256-GCM (0x01)"
		case v1.CipherDual:
			insp.CipherName = "Dual-Cipher AES-256-GCM + XChaCha20-Poly1305 (0x02)"
		default:
			insp.CipherName = fmt.Sprintf("Unknown (0x%02x)", insp.CipherSuite)
		}
	}

	return insp, nil
}

// countingWriter tracks exact bytes written to an underlying writer (such as a SHA-256 hasher).
type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}
