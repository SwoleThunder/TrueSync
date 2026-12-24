package integration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/zkvault/vault/internal/crypto/v1"
	"github.com/zkvault/vault/internal/engine"
)

// Fixed test-only key and multi-chunk parameters for permanent ZKV1 compatibility checks.
const (
	goldenPayloadSize = 200 * 1024 // 200 KiB (spans 4 chunks at 64 KiB)
	goldenChunkSize   = 64 * 1024  // 64 KiB chunks
)

// goldenMasterKey returns a deterministic 32-byte key used strictly for golden v1 fixtures.
func goldenMasterKey() []byte {
	return bytes.Repeat([]byte{0x42, 0x7A, 0x19, 0xE3}, 8)
}

// goldenPlaintext generates deterministic multi-chunk bytes and their SHA-256 hex digest.
func goldenPlaintext() ([]byte, string) {
	out := make([]byte, 0, goldenPayloadSize)
	var ctr [8]byte
	for i := uint64(0); len(out) < goldenPayloadSize; i++ {
		binary.BigEndian.PutUint64(ctr[:], i)
		sum := sha256.Sum256(ctr[:])
		remaining := goldenPayloadSize - len(out)
		if remaining < len(sum) {
			out = append(out, sum[:remaining]...)
		} else {
			out = append(out, sum[:]...)
		}
	}
	digest := sha256.Sum256(out)
	return out, hex.EncodeToString(digest[:])
}

// TestGoldenV1Compatibility ensures frozen ZKV1 fixtures remain permanently decryptable.
func TestGoldenV1Compatibility(t *testing.T) {
	fixtureDir := filepath.Join("..", "fixtures", "v1")
	expectedPlain, expectedDigest := goldenPlaintext()
	key := goldenMasterKey()

	fixtures := []struct {
		name  string
		suite uint8
		file  string
	}{
		{name: "Suite_0x01_AESGCM", suite: v1.CipherAESGCM, file: filepath.Join(fixtureDir, "suite_0x01_aesgcm.zkv")},
		{name: "Suite_0x02_DualCipher", suite: v1.CipherDual, file: filepath.Join(fixtureDir, "suite_0x02_dual.zkv")},
	}

	ctx := context.Background()
	pool := engine.NewPool(2)
	pool.Start(ctx)
	defer pool.Close()

	// Optional fixture generation mode: GENERATE_GOLDEN=1 go test ./tests/integration -run TestGoldenV1Compatibility
	if os.Getenv("GENERATE_GOLDEN") == "1" {
		if err := os.MkdirAll(fixtureDir, 0755); err != nil {
			t.Fatalf("failed to create fixture dir: %v", err)
		}
		for _, fx := range fixtures {
			var encBuf bytes.Buffer
			if err := v1.EncryptFile(ctx, key, bytes.NewReader(expectedPlain), &encBuf, int64(len(expectedPlain)), goldenChunkSize, fx.suite, pool); err != nil {
				t.Fatalf("failed to generate golden fixture %s: %v", fx.name, err)
			}
			if err := os.WriteFile(fx.file, encBuf.Bytes(), 0644); err != nil {
				t.Fatalf("failed to write golden fixture %s: %v", fx.file, err)
			}
		}
	}

	for _, fx := range fixtures {
		t.Run(fx.name, func(t *testing.T) {
			encBytes, err := os.ReadFile(fx.file)
			if err != nil {
				t.Fatalf("missing golden fixture %s (run GENERATE_GOLDEN=1 go test ./tests/integration -run TestGoldenV1Compatibility): %v", fx.file, err)
			}

			var decBuf bytes.Buffer
			if err := v1.DecryptFile(ctx, key, bytes.NewReader(encBytes), &decBuf, pool); err != nil {
				t.Fatalf("failed to decrypt golden v1 fixture %s: %v", fx.name, err)
			}

			actualSum := sha256.Sum256(decBuf.Bytes())
			actualDigest := hex.EncodeToString(actualSum[:])
			if actualDigest != expectedDigest {
				t.Fatalf("golden fixture %s digest mismatch: got %s, want %s", fx.name, actualDigest, expectedDigest)
			}
		})
	}
}
