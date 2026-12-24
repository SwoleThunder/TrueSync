package providers

import (
	"context"
	"errors"
	"io"
)

var (
	// ErrPreconditionFailed signals that a conditional write failed because the object changed concurrently.
	ErrPreconditionFailed = errors.New("precondition failed: object modified concurrently")
	// ErrNotSupported signals that the remote storage backend does not implement conditional writes.
	ErrNotSupported = errors.New("conditional write not supported by storage provider")
)

// Provider defines the interface for storage backends.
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

// ConditionalPutter is optionally implemented by storage providers supporting
// atomic compare-and-swap uploads via HTTP ETag / If-Match preconditions.
type ConditionalPutter interface {
	// PutIfMatch writes key only if its current ETag matches expectedETag.
	// When expectedETag is empty, the write succeeds only if key does not yet exist (If-None-Match: *).
	PutIfMatch(ctx context.Context, key string, reader io.Reader, size int64, expectedETag string) (string, error)
}

// ObjectInfo contains metadata about a stored object.
type ObjectInfo struct {
	Key  string
	Size int64
	ETag string
}
