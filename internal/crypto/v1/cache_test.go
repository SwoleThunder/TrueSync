package v1_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"sync"
	"sync/atomic"
	"testing"

	v1 "github.com/zkvault/vault/internal/crypto/v1"
	"github.com/zkvault/vault/internal/engine"
)

func TestChunkCacheDeduplicatesRangeProbesAndPurges(t *testing.T) {
	ctx := context.Background()
	masterKey := make([]byte, 32)
	_, _ = io.ReadFull(rand.Reader, masterKey)

	const chunkSize = 256 * 1024
	const totalSize = chunkSize * 4 // 1 MiB across 4 chunks
	plain := make([]byte, totalSize)
	_, _ = io.ReadFull(rand.Reader, plain)

	pool := engine.NewPool(4)
	pool.Start(ctx)
	defer pool.Close()

	var cipherBuf bytes.Buffer
	if err := v1.EncryptFile(ctx, masterKey, bytes.NewReader(plain), &cipherBuf, totalSize, chunkSize, v1.CipherAESGCM, pool); err != nil {
		t.Fatalf("EncryptFile failed: %v", err)
	}
	enc := cipherBuf.Bytes()

	var fetchCalls atomic.Int32
	fetcher := func(_ context.Context, start, end int64) (io.ReadCloser, error) {
		fetchCalls.Add(1)
		return io.NopCloser(bytes.NewReader(enc[start : end+1])), nil
	}

	cache := v1.NewChunkCache(4 * 1024 * 1024)

	// Simulate 8 concurrent small HTTP Range probes into chunk 0 (like <video> startup).
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(off int64) {
			defer wg.Done()
			rr, err := v1.OpenRangeReaderWithCache(ctx, masterKey, "obj-video-1", cache, fetcher)
			if err != nil {
				t.Errorf("OpenRangeReaderWithCache failed: %v", err)
				return
			}
			defer rr.Close()
			rr.SetReadahead(2)

			if _, err := rr.Seek(off, io.SeekStart); err != nil {
				t.Errorf("Seek failed: %v", err)
				return
			}
			got := make([]byte, 16*1024)
			if _, err := io.ReadFull(rr, got); err != nil {
				t.Errorf("ReadFull failed: %v", err)
				return
			}
			if !bytes.Equal(got, plain[off:off+int64(len(got))]) {
				t.Errorf("decrypted bytes mismatch at offset %d", off)
			}
		}(int64(i * 8192))
	}
	wg.Wait()

	// Lazy read-ahead should NOT fetch chunks 1..3 during tiny probes; singleflight should deduplicate chunk 0.
	if calls := fetchCalls.Load(); calls > 10 {
		t.Fatalf("expected minimal S3 range calls on probe hits, got %d", calls)
	}

	// Sequential reads across the same cached chunk should make zero additional S3 fetches.
	beforeHit := fetchCalls.Load()
	rr, err := v1.OpenRangeReaderWithCache(ctx, masterKey, "obj-video-1", cache, fetcher)
	if err != nil {
		t.Fatalf("re-open failed: %v", err)
	}
	probe := make([]byte, 32*1024)
	if _, err := io.ReadFull(rr, probe); err != nil {
		t.Fatalf("cached ReadFull failed: %v", err)
	}
	_ = rr.Close()
	if fetchCalls.Load() != beforeHit {
		t.Fatalf("expected 0 S3 calls on cache hit, got %d", fetchCalls.Load()-beforeHit)
	}
	if !bytes.Equal(probe, plain[:len(probe)]) {
		t.Fatalf("cached read content mismatch")
	}

	// Purge must wipe cache and force fresh fetches afterwards.
	cache.Purge()
	beforePurge := fetchCalls.Load()
	rr2, err := v1.OpenRangeReaderWithCache(ctx, masterKey, "obj-video-1", cache, fetcher)
	if err != nil {
		t.Fatalf("post-purge open failed: %v", err)
	}
	if _, err := io.ReadFull(rr2, probe); err != nil {
		t.Fatalf("post-purge read failed: %v", err)
	}
	_ = rr2.Close()
	if fetchCalls.Load() <= beforePurge {
		t.Fatalf("expected fresh S3 fetch after Purge()")
	}
}
