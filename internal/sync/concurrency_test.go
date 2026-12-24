package sync_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/zkvault/vault/internal/config"
	"github.com/zkvault/vault/internal/crypto/v1"
	"github.com/zkvault/vault/internal/engine"
	"github.com/zkvault/vault/internal/providers"
	"github.com/zkvault/vault/internal/providers/local"
	truesync "github.com/zkvault/vault/internal/sync"
)

// casOnlyProvider mimics an S3 backend with atomic If-Match / If-None-Match preconditions
// and intentionally omits AcquireLock so concurrent devices truly race on PutIfMatch.
type casOnlyProvider struct {
	inner     *local.LocalProvider
	casCalls  atomic.Int64
	conflicts atomic.Int64
}

func (p *casOnlyProvider) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	return p.inner.Put(ctx, key, r, size)
}
func (p *casOnlyProvider) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	return p.inner.Get(ctx, key)
}
func (p *casOnlyProvider) GetRange(ctx context.Context, key string, start, end int64) (io.ReadCloser, error) {
	return p.inner.GetRange(ctx, key, start, end)
}
func (p *casOnlyProvider) List(ctx context.Context, prefix string) ([]string, error) {
	return p.inner.List(ctx, prefix)
}
func (p *casOnlyProvider) Delete(ctx context.Context, key string) error {
	return p.inner.Delete(ctx, key)
}
func (p *casOnlyProvider) Stat(ctx context.Context, key string) (providers.ObjectInfo, error) {
	return p.inner.Stat(ctx, key)
}
func (p *casOnlyProvider) PutIfMatch(ctx context.Context, key string, r io.Reader, size int64, expectedETag string) (string, error) {
	p.casCalls.Add(1)
	etag, err := p.inner.PutIfMatch(ctx, key, r, size, expectedETag)
	if errors.Is(err, providers.ErrPreconditionFailed) {
		p.conflicts.Add(1)
	}
	return etag, err
}

// notSupportedCASProvider simulates a legacy S3 endpoint that returns 501 NotImplemented on conditional puts.
type notSupportedCASProvider struct {
	inner *local.LocalProvider
}

func (p *notSupportedCASProvider) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	return p.inner.Put(ctx, key, r, size)
}
func (p *notSupportedCASProvider) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	return p.inner.Get(ctx, key)
}
func (p *notSupportedCASProvider) GetRange(ctx context.Context, key string, start, end int64) (io.ReadCloser, error) {
	return p.inner.GetRange(ctx, key, start, end)
}
func (p *notSupportedCASProvider) List(ctx context.Context, prefix string) ([]string, error) {
	return p.inner.List(ctx, prefix)
}
func (p *notSupportedCASProvider) Delete(ctx context.Context, key string) error {
	return p.inner.Delete(ctx, key)
}
func (p *notSupportedCASProvider) Stat(ctx context.Context, key string) (providers.ObjectInfo, error) {
	return p.inner.Stat(ctx, key)
}
func (p *notSupportedCASProvider) PutIfMatch(ctx context.Context, key string, r io.Reader, size int64, expectedETag string) (string, error) {
	return "", providers.ErrNotSupported
}

func newTestSyncer(t *testing.T, root string, provider providers.Provider, vaultKey []byte) *truesync.Syncer {
	t.Helper()
	cfg := &config.Config{
		AppTitle:           "TrueSync",
		DefaultCipherSuite: v1.CipherAESGCM,
		MaxWorkers:         2,
		ChunkSizeSmall:     64 * 1024,
		ChunkSizeLarge:     64 * 1024,
		LargeFileThreshold: 10 * 1024 * 1024,
		VaultStoragePath:   filepath.Join(root, "state"),
		VaultTempPath:      filepath.Join(root, "temp"),
		VaultManifestKey:   "manifest.zkv",
		StorageProvider:    "local",
	}
	pool := engine.NewPool(2)
	pool.Start(context.Background())
	t.Cleanup(pool.Close)
	return truesync.NewSyncer(cfg, provider, vaultKey, pool)
}

func TestConditionalPutMultiWriterNoLostWrites(t *testing.T) {
	tmpRoot := t.TempDir()
	baseLocal, err := local.NewLocalProvider(filepath.Join(tmpRoot, "remote"))
	if err != nil {
		t.Fatalf("init local provider: %v", err)
	}
	casProv := &casOnlyProvider{inner: baseLocal}

	vaultKey := make([]byte, 32)
	if _, err := rand.Read(vaultKey); err != nil {
		t.Fatalf("generate key: %v", err)
	}

	const numDevices = 8
	const filesPerDevice = 2
	ctx := context.Background()

	var wg sync.WaitGroup
	errCh := make(chan error, numDevices*filesPerDevice)

	for d := 0; d < numDevices; d++ {
		devDir := filepath.Join(tmpRoot, fmt.Sprintf("dev-%d", d))
		syncer := newTestSyncer(t, devDir, casProv, vaultKey)
		wg.Add(1)
		go func(devID int, s *truesync.Syncer) {
			defer wg.Done()
			for f := 0; f < filesPerDevice; f++ {
				rel := fmt.Sprintf("devices/dev-%d/photo-%d.bin", devID, f)
				payload := []byte(fmt.Sprintf("payload-from-device-%d-file-%d", devID, f))
				if _, err := s.PutBytes(ctx, rel, payload); err != nil {
					errCh <- fmt.Errorf("dev %d file %d failed: %w", devID, f, err)
				}
			}
		}(d, syncer)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	if casProv.casCalls.Load() < numDevices*filesPerDevice {
		t.Fatalf("expected at least %d CAS PutIfMatch calls, got %d", numDevices*filesPerDevice, casProv.casCalls.Load())
	}

	verifier := newTestSyncer(t, filepath.Join(tmpRoot, "verifier"), casProv, vaultKey)
	manifest, err := verifier.ManifestSnapshot(ctx)
	if err != nil {
		t.Fatalf("ManifestSnapshot failed: %v", err)
	}

	expectedCount := numDevices * filesPerDevice
	if len(manifest.Files) != expectedCount {
		t.Fatalf("expected %d merged files, got %d", expectedCount, len(manifest.Files))
	}

	for d := 0; d < numDevices; d++ {
		for f := 0; f < filesPerDevice; f++ {
			rel := fmt.Sprintf("devices/dev-%d/photo-%d.bin", d, f)
			want := []byte(fmt.Sprintf("payload-from-device-%d-file-%d", d, f))
			got, _, err := verifier.GetBytes(ctx, rel)
			if err != nil {
				t.Fatalf("GetBytes(%s) failed: %v", rel, err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("content mismatch for %s", rel)
			}
		}
	}
}

func TestConditionalPutFallbackWhenNotSupported(t *testing.T) {
	tmpRoot := t.TempDir()
	baseLocal, err := local.NewLocalProvider(filepath.Join(tmpRoot, "remote"))
	if err != nil {
		t.Fatalf("init local provider: %v", err)
	}
	prov := &notSupportedCASProvider{inner: baseLocal}

	vaultKey := make([]byte, 32)
	_, _ = rand.Read(vaultKey)
	syncer := newTestSyncer(t, tmpRoot, prov, vaultKey)

	ctx := context.Background()
	want := []byte("fallback-verify-content")
	if _, err := syncer.PutBytes(ctx, "notes/fallback.txt", want); err != nil {
		t.Fatalf("PutBytes fallback failed: %v", err)
	}

	got, _, err := syncer.GetBytes(ctx, "notes/fallback.txt")
	if err != nil {
		t.Fatalf("GetBytes failed: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("fallback payload mismatch")
	}
}

func TestRemoteManifestETagChangesOnCommit(t *testing.T) {
	tmpRoot := t.TempDir()
	baseLocal, err := local.NewLocalProvider(filepath.Join(tmpRoot, "remote"))
	if err != nil {
		t.Fatalf("init local provider: %v", err)
	}
	vaultKey := make([]byte, 32)
	_, _ = rand.Read(vaultKey)
	syncer := newTestSyncer(t, tmpRoot, baseLocal, vaultKey)

	ctx := context.Background()

	etag0, exists0, err := syncer.RemoteManifestETag(ctx)
	if err != nil || exists0 || etag0 != "" {
		t.Fatalf("empty vault expected (\"\", false, nil), got (%q, %v, %v)", etag0, exists0, err)
	}

	if _, err := syncer.PutBytes(ctx, "a.txt", []byte("one")); err != nil {
		t.Fatalf("first PutBytes failed: %v", err)
	}
	etag1, exists1, err := syncer.RemoteManifestETag(ctx)
	if err != nil || !exists1 || etag1 == "" {
		t.Fatalf("expected non-empty etag1 after commit, got (%q, %v, %v)", etag1, exists1, err)
	}

	etag1Again, exists1Again, err := syncer.RemoteManifestETag(ctx)
	if err != nil || !exists1Again || etag1Again != etag1 {
		t.Fatalf("expected stable etag1=%q, got %q", etag1, etag1Again)
	}

	if _, err := syncer.PutBytes(ctx, "b.txt", []byte("two")); err != nil {
		t.Fatalf("second PutBytes failed: %v", err)
	}
	etag2, exists2, err := syncer.RemoteManifestETag(ctx)
	if err != nil || !exists2 || etag2 == "" || etag2 == etag1 {
		t.Fatalf("expected new etag2 != %q, got (%q, %v, %v)", etag1, etag2, exists2, err)
	}
}
