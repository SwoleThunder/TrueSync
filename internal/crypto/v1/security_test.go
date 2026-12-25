package v1

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"testing"

	"github.com/zkvault/vault/internal/engine"
)

func testRandomBytes(t testing.TB, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		t.Fatalf("rand.Read failed: %v", err)
	}
	return b
}

func newTestPool(t testing.TB, workers int) (*engine.Pool, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	pool := engine.NewPool(workers)
	pool.Start(ctx)
	return pool, func() {
		cancel()
		pool.Close()
	}
}

func encryptBlob(t *testing.T, key, plain []byte, chunkSize uint32, suite uint8) []byte {
	t.Helper()
	pool, cleanup := newTestPool(t, 4)
	defer cleanup()

	var out bytes.Buffer
	if err := EncryptFile(context.Background(), key, bytes.NewReader(plain), &out, int64(len(plain)), chunkSize, suite, pool); err != nil {
		t.Fatalf("EncryptFile(suite=0x%02x) failed: %v", suite, err)
	}
	return out.Bytes()
}

func decryptBlob(t *testing.T, key, blob []byte) ([]byte, error) {
	t.Helper()
	pool, cleanup := newTestPool(t, 4)
	defer cleanup()

	var out bytes.Buffer
	err := DecryptFile(context.Background(), key, bytes.NewReader(blob), &out, pool)
	return out.Bytes(), err
}

func allSuites() []struct {
	name string
	id   uint8
	tag  int
} {
	return []struct {
		name string
		id   uint8
		tag  int
	}{
		{name: "AES-256-GCM", id: CipherAESGCM, tag: 16},
		{name: "Dual-Cipher", id: CipherDual, tag: 32},
	}
}

// Test 1: Tampered ciphertext on multi-chunk files (also verifies no deadlock when a worker fails).
func TestZKV1_TamperedCiphertext(t *testing.T) {
	key := testRandomBytes(t, 32)
	plain := testRandomBytes(t, 4*4096+123)

	for _, s := range allSuites() {
		t.Run(s.name, func(t *testing.T) {
			blob := encryptBlob(t, key, plain, 4096, s.id)
			tampered := append([]byte(nil), blob...)
			tampered[HeaderSize+256] ^= 0x01 // Flip 1 bit in chunk 0

			if _, err := decryptBlob(t, key, tampered); err == nil {
				t.Fatalf("expected auth error on tampered ciphertext for %s", s.name)
			}
		})
	}
}

// Test 2: Wrong master key fails file-key unwrap cleanly.
func TestZKV1_WrongKey(t *testing.T) {
	key := testRandomBytes(t, 32)
	wrongKey := append([]byte(nil), key...)
	wrongKey[0] ^= 0x01

	for _, s := range allSuites() {
		t.Run(s.name, func(t *testing.T) {
			blob := encryptBlob(t, key, []byte("confidential vault content"), 4096, s.id)
			if _, err := decryptBlob(t, wrongKey, blob); err == nil {
				t.Fatalf("expected error decrypting with wrong key for %s", s.name)
			}
		})
	}
}

// Test 3: Truncated ciphertext (1 byte missing or trailing chunk dropped) fails without leaking goroutines.
func TestZKV1_TruncatedData(t *testing.T) {
	key := testRandomBytes(t, 32)
	plain := testRandomBytes(t, 3*4096+50)

	for _, s := range allSuites() {
		t.Run(s.name, func(t *testing.T) {
			blob := encryptBlob(t, key, plain, 4096, s.id)

			if _, err := decryptBlob(t, key, blob[:len(blob)-1]); err == nil {
				t.Fatalf("expected error on 1-byte truncation for %s", s.name)
			}
			if _, err := decryptBlob(t, key, blob[:HeaderSize+4096+s.tag]); err == nil {
				t.Fatalf("expected error when trailing chunks are dropped for %s", s.name)
			}
			if _, err := decryptBlob(t, key, blob[:HeaderSize-1]); err == nil {
				t.Fatalf("expected error on truncated header for %s", s.name)
			}
		})
	}
}

// Test 4: Corrupted header fields (magic, version, suite, zero chunk size, length, salt, wrapped key).
func TestZKV1_CorruptedHeader(t *testing.T) {
	key := testRandomBytes(t, 32)
	blob := encryptBlob(t, key, testRandomBytes(t, 6000), 4096, CipherAESGCM)

	// Explicitly verify ChunkSize == 0 does not cause an infinite loop.
	zeroChunk := append([]byte(nil), blob...)
	binary.BigEndian.PutUint32(zeroChunk[8:12], 0)
	if _, err := decryptBlob(t, key, zeroChunk); err == nil {
		t.Fatal("expected error for zero chunk size header")
	}

	// Flip magic, version, suite, flags, original size, salt, and wrapped key bytes.
	for _, offset := range []int{0, 5, 6, 7, 19, 24, 60, 100} {
		bad := append([]byte(nil), blob...)
		bad[offset] ^= 0x80
		if _, err := decryptBlob(t, key, bad); err == nil {
			t.Fatalf("expected error on corrupted header byte %d", offset)
		}
	}
}

// Test 5: Reordered chunks fail because chunk index is cryptographically bound into subkey/nonce.
func TestZKV1_ReorderedChunks(t *testing.T) {
	key := testRandomBytes(t, 32)
	const cs = 4096
	plain := testRandomBytes(t, cs*3)

	for _, s := range allSuites() {
		t.Run(s.name, func(t *testing.T) {
			blob := encryptBlob(t, key, plain, cs, s.id)
			stride := cs + s.tag

			swapped := append([]byte(nil), blob...)
			c0 := append([]byte(nil), blob[HeaderSize:HeaderSize+stride]...)
			c1 := append([]byte(nil), blob[HeaderSize+stride:HeaderSize+2*stride]...)
			copy(swapped[HeaderSize:HeaderSize+stride], c1)
			copy(swapped[HeaderSize+stride:HeaderSize+2*stride], c0)

			if _, err := decryptBlob(t, key, swapped); err == nil {
				t.Fatalf("expected error on swapped chunks for %s", s.name)
			}
		})
	}
}

// Test 6: Duplicated / replayed chunk fails authentication.
func TestZKV1_DuplicatedChunk(t *testing.T) {
	key := testRandomBytes(t, 32)
	const cs = 4096
	plain := testRandomBytes(t, cs*2)

	for _, s := range allSuites() {
		t.Run(s.name, func(t *testing.T) {
			blob := encryptBlob(t, key, plain, cs, s.id)
			stride := cs + s.tag

			dup := append([]byte(nil), blob...)
			copy(dup[HeaderSize+stride:HeaderSize+2*stride], dup[HeaderSize:HeaderSize+stride])

			if _, err := decryptBlob(t, key, dup); err == nil {
				t.Fatalf("expected error on duplicated chunk for %s", s.name)
			}
		})
	}
}

// Test 7: Empty (0-byte) file round-trips cleanly without panic.
func TestZKV1_EmptyFile(t *testing.T) {
	key := testRandomBytes(t, 32)
	for _, s := range allSuites() {
		t.Run(s.name, func(t *testing.T) {
			blob := encryptBlob(t, key, nil, 4096, s.id)
			if len(blob) != HeaderSize {
				t.Fatalf("expected %d-byte header-only blob, got %d", HeaderSize, len(blob))
			}
			got, err := decryptBlob(t, key, blob)
			if err != nil {
				t.Fatalf("empty file decrypt failed: %v", err)
			}
			if len(got) != 0 {
				t.Fatalf("expected 0 bytes, got %d", len(got))
			}
		})
	}
}

// Test 8: Chunk boundary sizes (1, cs-1, cs, cs+1, 2*cs-1, 2*cs, 2*cs+1).
func TestZKV1_ChunkBoundaries(t *testing.T) {
	key := testRandomBytes(t, 32)
	const cs = 4096

	for _, s := range allSuites() {
		t.Run(s.name, func(t *testing.T) {
			for _, size := range []int{1, cs - 1, cs, cs + 1, cs*2 - 1, cs * 2, cs*2 + 1} {
				plain := testRandomBytes(t, size)
				blob := encryptBlob(t, key, plain, cs, s.id)
				got, err := decryptBlob(t, key, blob)
				if err != nil {
					t.Fatalf("size %d decrypt failed: %v", size, err)
				}
				if !bytes.Equal(got, plain) {
					t.Fatalf("size %d plaintext mismatch", size)
				}
			}
		})
	}
}

// Test 9: Multi-chunk payload + cross-boundary RangeReader seeking (HTTP 206 video streaming path).
func TestZKV1_LargeMultiChunkAndRangeReader(t *testing.T) {
	key := testRandomBytes(t, 32)
	const cs = 64 * 1024
	plain := testRandomBytes(t, 5*cs+12345)

	for _, s := range allSuites() {
		t.Run(s.name, func(t *testing.T) {
			blob := encryptBlob(t, key, plain, cs, s.id)

			fetcher := func(_ context.Context, start, end int64) (io.ReadCloser, error) {
				if start < 0 || end >= int64(len(blob)) || start > end {
					return nil, io.ErrUnexpectedEOF
				}
				return io.NopCloser(bytes.NewReader(blob[start : end+1])), nil
			}

			rr, err := OpenRangeReader(context.Background(), key, fetcher)
			if err != nil {
				t.Fatalf("OpenRangeReader failed: %v", err)
			}
			defer rr.Close()

			if rr.Size() != int64(len(plain)) {
				t.Fatalf("size mismatch: got %d, want %d", rr.Size(), len(plain))
			}

			// Read across chunk 1 -> chunk 4 boundary.
			offset := int64(cs + 777)
			length := int64(3*cs + 500)
			var rangeOut bytes.Buffer
			n, err := rr.WriteRange(offset, length, &rangeOut)
			if err != nil || n != length {
				t.Fatalf("WriteRange failed: n=%d err=%v", n, err)
			}
			if !bytes.Equal(rangeOut.Bytes(), plain[offset:offset+length]) {
				t.Fatalf("range bytes mismatch for %s", s.name)
			}
		})
	}
}

// Test 10: In-place AEAD produces bit-for-bit identical output to allocating EncryptChunk / DecryptChunk.
func TestZKV1_InPlaceCodecParity(t *testing.T) {
	key := testRandomBytes(t, 32)
	salt := testRandomBytes(t, 32)
	aad := testRandomBytes(t, HeaderSize+32)
	plain := testRandomBytes(t, 8192+17)

	for _, s := range allSuites() {
		t.Run(s.name, func(t *testing.T) {
			subKey, nonce := DeriveChunkKeyNonce(key, salt, 7, false)

			allocCT, err := EncryptChunk(s.id, subKey, nonce, plain, aad)
			if err != nil {
				t.Fatalf("EncryptChunk failed: %v", err)
			}

			inPlaceBuf := make([]byte, len(plain), len(plain)+maxTagOverhead)
			copy(inPlaceBuf, plain)
			inPlaceCT, err := EncryptChunkInPlace(s.id, subKey, nonce, inPlaceBuf, aad)
			if err != nil {
				t.Fatalf("EncryptChunkInPlace failed: %v", err)
			}
			if !bytes.Equal(allocCT, inPlaceCT) {
				t.Fatalf("in-place ciphertext differed from allocating EncryptChunk for %s", s.name)
			}

			decBuf := append([]byte(nil), inPlaceCT...)
			gotPT, err := DecryptChunkInPlace(s.id, subKey, nonce, decBuf, aad)
			if err != nil {
				t.Fatalf("DecryptChunkInPlace failed: %v", err)
			}
			if !bytes.Equal(gotPT, plain) {
				t.Fatalf("in-place plaintext mismatch for %s", s.name)
			}
		})
	}
}

// BenchmarkZKV1Stream profiles throughput and heap allocations for 64 MiB encrypt+decrypt.
func BenchmarkZKV1Stream(b *testing.B) {
	const payloadSize = 64 * 1024 * 1024
	const chunkSize = 4 * 1024 * 1024

	key := testRandomBytes(b, 32)
	plain := testRandomBytes(b, payloadSize)
	pool, cleanup := newTestPool(b, 0) // 0 uses runtime.NumCPU()
	defer cleanup()

	for _, s := range allSuites() {
		b.Run(s.name, func(b *testing.B) {
			var encBuf bytes.Buffer
			encBuf.Grow(payloadSize + 1024*1024)

			b.SetBytes(payloadSize * 2) // 64 MiB encrypt + 64 MiB decrypt per op
			b.ReportAllocs()
			b.ResetTimer()

			for i := 0; i < b.N; i++ {
				encBuf.Reset()
				if err := EncryptFile(context.Background(), key, bytes.NewReader(plain), &encBuf, payloadSize, chunkSize, s.id, pool); err != nil {
					b.Fatalf("encrypt failed: %v", err)
				}
				if err := DecryptFile(context.Background(), key, bytes.NewReader(encBuf.Bytes()), io.Discard, pool); err != nil {
					b.Fatalf("decrypt failed: %v", err)
				}
			}
		})
	}
}
