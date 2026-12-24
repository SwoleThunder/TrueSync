package integration

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"sync/atomic"
	"testing"

	"github.com/zkvault/vault/internal/crypto"
	"github.com/zkvault/vault/internal/crypto/v1"
	"github.com/zkvault/vault/internal/engine"
)

// TestZKV1RandomAccessRangeReader proves only requested chunks are fetched and authenticated across both cipher suites.
func TestZKV1RandomAccessRangeReader(t *testing.T) {
	const (
		chunkSize   = 64 * 1024        // 64 KiB chunks
		payloadSize = 10*chunkSize + 12345 // 11 chunks (non-aligned final chunk)
	)

	plaintext := make([]byte, payloadSize)
	if _, err := io.ReadFull(rand.Reader, plaintext); err != nil {
		t.Fatalf("generate plaintext: %v", err)
	}

	masterKey, err := crypto.GenerateMasterKey()
	if err != nil {
		t.Fatalf("generate master key: %v", err)
	}

	suites := []struct {
		name string
		id   uint8
	}{
		{name: "Suite_0x01_AESGCM", id: v1.CipherAESGCM},
		{name: "Suite_0x02_DualCipher", id: v1.CipherDual},
	}

	ctx := context.Background()
	pool := engine.NewPool(4)
	pool.Start(ctx)
	defer pool.Close()

	for _, suite := range suites {
		t.Run(suite.name, func(t *testing.T) {
			var encBuf bytes.Buffer
			if err := v1.EncryptFile(ctx, masterKey, bytes.NewReader(plaintext), &encBuf, int64(len(plaintext)), chunkSize, suite.id, pool); err != nil {
				t.Fatalf("encrypt failed: %v", err)
			}
			encBytes := encBuf.Bytes()

			var fetchCount atomic.Int64
			fetcher := func(_ context.Context, start, end int64) (io.ReadCloser, error) {
				fetchCount.Add(1)
				if start < 0 || end >= int64(len(encBytes)) || start > end {
					return nil, io.ErrUnexpectedEOF
				}
				return io.NopCloser(bytes.NewReader(encBytes[start : end+1])), nil
			}

			rr, err := v1.OpenRangeReader(ctx, masterKey, fetcher)
			if err != nil {
				t.Fatalf("OpenRangeReader failed: %v", err)
			}
			defer rr.Close()

			if rr.Size() != int64(len(plaintext)) {
				t.Fatalf("Size() = %d, want %d", rr.Size(), len(plaintext))
			}
			if got := fetchCount.Load(); got != 1 {
				t.Fatalf("expected 1 fetch for header, got %d", got)
			}

			// 1. Seek straight to middle of chunk 7 and read 4 KiB: must fetch ONLY chunk 7.
			offset := int64(7*chunkSize + 2048)
			var slice1 bytes.Buffer
			if _, err := rr.WriteRange(offset, 4096, &slice1); err != nil {
				t.Fatalf("WriteRange chunk 7 failed: %v", err)
			}
			if !bytes.Equal(slice1.Bytes(), plaintext[offset:offset+4096]) {
				t.Fatal("chunk 7 decrypted slice mismatch")
			}
			if got := fetchCount.Load(); got != 2 {
				t.Fatalf("expected exactly 2 fetches (header + chunk 7), got %d", got)
			}

			// 2. Second read within chunk 7 must hit RAM cache with 0 additional fetches.
			var slice2 bytes.Buffer
			if _, err := rr.WriteRange(offset+8192, 1024, &slice2); err != nil {
				t.Fatalf("cached chunk 7 read failed: %v", err)
			}
			if !bytes.Equal(slice2.Bytes(), plaintext[offset+8192:offset+8192+1024]) {
				t.Fatal("cached chunk 7 slice mismatch")
			}
			if got := fetchCount.Load(); got != 2 {
				t.Fatalf("expected cache hit (still 2 fetches), got %d", got)
			}

			// 3. Read spanning across boundary from chunk 7 into chunk 8 (adds 1 fetch).
			crossOffset := int64(8*chunkSize - 512)
			var crossBuf bytes.Buffer
			if _, err := rr.WriteRange(crossOffset, 2048, &crossBuf); err != nil {
				t.Fatalf("cross-boundary read failed: %v", err)
			}
			if !bytes.Equal(crossBuf.Bytes(), plaintext[crossOffset:crossOffset+2048]) {
				t.Fatal("cross-boundary decrypted slice mismatch")
			}
			if got := fetchCount.Load(); got != 3 {
				t.Fatalf("expected 3 fetches after crossing into chunk 8, got %d", got)
			}

			// 4. Read the final partial chunk (chunk 10) via io.SeekEnd.
			if _, err := rr.Seek(-5000, io.SeekEnd); err != nil {
				t.Fatalf("SeekEnd failed: %v", err)
			}
			tail, err := io.ReadAll(rr)
			if err != nil {
				t.Fatalf("ReadAll tail failed: %v", err)
			}
			if !bytes.Equal(tail, plaintext[len(plaintext)-5000:]) {
				t.Fatal("final partial chunk tail mismatch")
			}

			// 5. Tamper with a single byte inside chunk 3 and verify authentication fails.
			tampered := append([]byte(nil), encBytes...)
			tampered[v1.HeaderSize+3*(chunkSize+16)+100] ^= 0xFF
			tamperedFetcher := func(_ context.Context, start, end int64) (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader(tampered[start : end+1])), nil
			}
			trr, err := v1.OpenRangeReader(ctx, masterKey, tamperedFetcher)
			if err != nil {
				t.Fatalf("OpenRangeReader on tampered chunk body should still open header: %v", err)
			}
			defer trr.Close()
			if _, err := trr.WriteRange(int64(3*chunkSize), 1024, io.Discard); err == nil {
				t.Fatal("expected authentication failure when reading tampered chunk 3")
			}
		})
	}

	// 6. Verify 0-byte empty file works cleanly with RangeReader.
	t.Run("EmptyFile", func(t *testing.T) {
		var encBuf bytes.Buffer
		if err := v1.EncryptFile(ctx, masterKey, bytes.NewReader(nil), &encBuf, 0, chunkSize, v1.CipherAESGCM, pool); err != nil {
			t.Fatalf("encrypt empty failed: %v", err)
		}
		encBytes := encBuf.Bytes()
		rr, err := v1.OpenRangeReader(ctx, masterKey, func(_ context.Context, start, end int64) (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(encBytes[start : end+1])), nil
		})
		if err != nil {
			t.Fatalf("OpenRangeReader empty failed: %v", err)
		}
		defer rr.Close()

		data, err := io.ReadAll(rr)
		if err != nil || len(data) != 0 {
			t.Fatalf("expected 0 bytes, got %d (err=%v)", len(data), err)
		}
	})
}
