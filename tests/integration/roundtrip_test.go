package integration

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"testing"

	"github.com/zkvault/vault/internal/crypto"
	"github.com/zkvault/vault/internal/crypto/v1"
	"github.com/zkvault/vault/internal/engine"
)

// TestV1RoundTrip verifies multi-chunk encryption and decryption across both v1 cipher suites.
func TestV1RoundTrip(t *testing.T) {
	suites := []uint8{v1.CipherAESGCM, v1.CipherDual}

	for _, suite := range suites {
		t.Run(fmt.Sprintf("Suite_0x%02x", suite), func(t *testing.T) {
			masterKey, _ := crypto.GenerateMasterKey()

			// Test data: 10 MB (multiple chunks)
			dataSize := 10 * 1024 * 1024
			originalData := make([]byte, dataSize)
			io.ReadFull(rand.Reader, originalData)

			pool := engine.NewPool(0)
			ctx := context.Background()
			pool.Start(ctx)

			// Encrypt
			reader := bytes.NewReader(originalData)
			var encrypted bytes.Buffer
			err := v1.EncryptFile(ctx, masterKey, reader, &encrypted, int64(dataSize), 1024*1024, suite, pool)
			if err != nil {
				t.Fatalf("Encryption failed: %v", err)
			}

			// Decrypt
			encReader := bytes.NewReader(encrypted.Bytes())
			var decrypted bytes.Buffer
			err = v1.DecryptFile(ctx, masterKey, encReader, &decrypted, pool)
			if err != nil {
				t.Fatalf("Decryption failed: %v", err)
			}

			if !bytes.Equal(originalData, decrypted.Bytes()) {
				t.Fatal("Decrypted data does not match original")
			}
		})
	}
}
