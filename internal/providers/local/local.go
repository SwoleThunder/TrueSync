package local

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"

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

// fullPath resolves a storage key relative to the provider root.
func (p *LocalProvider) fullPath(key string) string {
	return filepath.Join(p.root, key)
}

// Put writes an object stream to disk, creating parent directories as needed.
func (p *LocalProvider) Put(ctx context.Context, key string, reader io.Reader, size int64) error {
	path := p.fullPath(key)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}

	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	_, err = io.Copy(f, reader)
	return err
}

// Get opens an object for full sequential reading.
func (p *LocalProvider) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	return os.Open(p.fullPath(key))
}

// GetRange opens an object bounded to an inclusive byte range for streaming reads.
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

// rangeReadCloser pairs a bounded SectionReader with the underlying file closer.
type rangeReadCloser struct {
	*io.SectionReader
	closer io.Closer
}

// Close releases the underlying file handle.
func (r *rangeReadCloser) Close() error {
	return r.closer.Close()
}

// List walks the provider root and returns all file keys matching the prefix.
func (p *LocalProvider) List(ctx context.Context, prefix string) ([]string, error) {
	var keys []string
	err := filepath.Walk(p.root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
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

// Delete removes an object from local storage.
func (p *LocalProvider) Delete(ctx context.Context, key string) error {
	return os.Remove(p.fullPath(key))
}

// Stat retrieves basic metadata for a stored object.
func (p *LocalProvider) Stat(ctx context.Context, key string) (providers.ObjectInfo, error) {
	info, err := os.Stat(p.fullPath(key))
	if err != nil {
		return providers.ObjectInfo{}, err
	}
	return providers.ObjectInfo{
		Key:  key,
		Size: info.Size(),
	}, nil
}
