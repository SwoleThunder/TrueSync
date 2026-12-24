package providers

import (
	"context"
	"io"
)

// Provider defines the interface for storage backends
type Provider interface {
	// Put stores an object
	Put(ctx context.Context, key string, reader io.Reader, size int64) error
	
	// Get retrieves an object
	Get(ctx context.Context, key string) (io.ReadCloser, error)
	
	// GetRange retrieves a specific byte range of an object
	GetRange(ctx context.Context, key string, start, end int64) (io.ReadCloser, error)
	
	// List returns keys starting with prefix
	List(ctx context.Context, prefix string) ([]string, error)
	
	// Delete removes an object
	Delete(ctx context.Context, key string) error
	
	// Stat returns metadata about an object
	Stat(ctx context.Context, key string) (ObjectInfo, error)
}

// ObjectInfo contains metadata about a stored object
type ObjectInfo struct {
	Key  string
	Size int64
}
