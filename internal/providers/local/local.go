package local

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zkvault/vault/internal/providers"
)

// maxHashETagSize bounds full-content ETag hashing to small metadata blobs (e.g. manifest.zkv)
// so Stat remains O(1) on multi-GB media objects.
const maxHashETagSize = 4 * 1024 * 1024

// LocalProvider stores encrypted vault objects on the local filesystem.
type LocalProvider struct {
	root string
}

// NewLocalProvider initializes the root directory with owner-only permissions.
func NewLocalProvider(root string) (*LocalProvider, error) {
	if err := os.MkdirAll(root, 0700); err != nil {
		return nil, err
	}
	return &LocalProvider{root: root}, nil
}

func (p *LocalProvider) fullPath(key string) string {
	return filepath.Join(p.root, key)
}

// Put writes an object atomically via a temp file and os.Rename so concurrent readers never see partial writes.
func (p *LocalProvider) Put(ctx context.Context, key string, reader io.Reader, size int64) error {
	destPath := p.fullPath(key)
	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}

	tmp, err := os.CreateTemp(dir, ".put-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()

	if _, err := io.Copy(tmp, reader); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, destPath)
}

// PutIfMatch performs an atomic compare-and-swap upload guarded by an OS-atomic lockfile.
func (p *LocalProvider) PutIfMatch(ctx context.Context, key string, reader io.Reader, size int64, expectedETag string) (string, error) {
	lockName := "cas-" + sanitizeLockKey(key)
	release, err := p.AcquireLock(ctx, lockName, 30*time.Second)
	if err != nil {
		return "", err
	}
	defer release()

	expected := strings.Trim(expectedETag, `"`)
	current, statErr := p.Stat(ctx, key)

	if expected == "" {
		// Create-only precondition (equivalent to S3 If-None-Match: *).
		if statErr == nil {
			return "", providers.ErrPreconditionFailed
		}
		if !os.IsNotExist(statErr) {
			return "", statErr
		}
	} else {
		// Update precondition (equivalent to S3 If-Match: <etag>).
		if statErr != nil {
			if os.IsNotExist(statErr) {
				return "", providers.ErrPreconditionFailed
			}
			return "", statErr
		}
		if current.ETag != expected {
			return "", providers.ErrPreconditionFailed
		}
	}

	if err := p.Put(ctx, key, reader, size); err != nil {
		return "", err
	}
	updated, err := p.Stat(ctx, key)
	if err != nil {
		return "", err
	}
	return updated.ETag, nil
}

func (p *LocalProvider) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	return os.Open(p.fullPath(key))
}

func (p *LocalProvider) GetRange(ctx context.Context, key string, start, end int64) (io.ReadCloser, error) {
	f, err := os.Open(p.fullPath(key))
	if err != nil {
		return nil, err
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		f.Close()
		return nil, err
	}
	return &rangeReadCloser{
		SectionReader: io.NewSectionReader(f, start, end-start+1),
		closer:        f,
	}, nil
}

type rangeReadCloser struct {
	*io.SectionReader
	closer io.Closer
}

func (r *rangeReadCloser) Close() error { return r.closer.Close() }

func (p *LocalProvider) List(ctx context.Context, prefix string) ([]string, error) {
	var keys []string
	err := filepath.Walk(p.root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if info.IsDir() || strings.HasPrefix(info.Name(), ".put-") || strings.HasPrefix(info.Name(), ".lock-") {
			return nil
		}
		rel, err := filepath.Rel(p.root, path)
		if err != nil {
			return err
		}
		if strings.HasPrefix(rel, prefix) {
			keys = append(keys, rel)
		}
		return nil
	})
	return keys, err
}

func (p *LocalProvider) Delete(ctx context.Context, key string) error {
	return os.Remove(p.fullPath(key))
}

// Stat returns size and a deterministic ETag for a stored local object.
func (p *LocalProvider) Stat(ctx context.Context, key string) (providers.ObjectInfo, error) {
	full := p.fullPath(key)
	info, err := os.Stat(full)
	if err != nil {
		return providers.ObjectInfo{}, err
	}
	etag, err := computeLocalETag(full, info)
	if err != nil {
		return providers.ObjectInfo{}, err
	}
	return providers.ObjectInfo{Key: key, Size: info.Size(), ETag: etag}, nil
}

// AcquireLock creates an OS-atomic lockfile (O_CREATE|O_EXCL) with stale-lock recovery.
func (p *LocalProvider) AcquireLock(ctx context.Context, name string, ttl time.Duration) (func() error, error) {
	if err := os.MkdirAll(p.root, 0700); err != nil {
		return nil, err
	}
	lockPath := filepath.Join(p.root, ".lock-"+name)
	for {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err == nil {
			_, _ = f.WriteString(time.Now().UTC().Format(time.RFC3339Nano))
			_ = f.Close()
			return func() error {
				if rmErr := os.Remove(lockPath); rmErr != nil && !os.IsNotExist(rmErr) {
					return rmErr
				}
				return nil
			}, nil
		}
		if !os.IsExist(err) {
			return nil, err
		}
		if info, statErr := os.Stat(lockPath); statErr == nil && time.Since(info.ModTime()) > ttl {
			_ = os.Remove(lockPath)
			continue
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// computeLocalETag hashes small metadata blobs for exact CAS matching and uses size-mtime for large files.
func computeLocalETag(fullPath string, info os.FileInfo) (string, error) {
	if info.Size() <= maxHashETagSize {
		f, err := os.Open(fullPath)
		if err != nil {
			return "", err
		}
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return "", err
		}
		return hex.EncodeToString(h.Sum(nil)), nil
	}
	return fmt.Sprintf("%x-%x", info.Size(), info.ModTime().UnixNano()), nil
}

func sanitizeLockKey(key string) string {
	r := strings.NewReplacer("/", "_", "\\", "_", "..", "_")
	return r.Replace(key)
}
