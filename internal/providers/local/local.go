package local

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zkvault/vault/internal/providers"
)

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

func (p *LocalProvider) Stat(ctx context.Context, key string) (providers.ObjectInfo, error) {
	info, err := os.Stat(p.fullPath(key))
	if err != nil {
		return providers.ObjectInfo{}, err
	}
	return providers.ObjectInfo{Key: key, Size: info.Size()}, nil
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
