package sync

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/zkvault/vault/internal/crypto/v1"
	"github.com/zkvault/vault/internal/engine"
)

// FileEntry maps a logical plaintext path to its opaque encrypted object key and hash.
type FileEntry struct {
	ObjectKey string    `json:"object_key"`
	SHA256    string    `json:"sha256"`
	Size      int64     `json:"size"`
	ModTime   int64     `json:"mod_time"`
	SyncedAt  time.Time `json:"synced_at"`
}

// Manifest stores the full zero-knowledge index of vault files and opaque object IDs.
type Manifest struct {
	Version   int                  `json:"version"`
	UpdatedAt time.Time            `json:"updated_at"`
	Files     map[string]FileEntry `json:"files"`
}

// NewManifest returns an initialized empty manifest.
func NewManifest() *Manifest {
	return &Manifest{
		Version:   1,
		UpdatedAt: time.Now().UTC(),
		Files:     make(map[string]FileEntry),
	}
}

// GenerateObjectKey creates a random opaque S3 object key that leaks no filename metadata.
func GenerateObjectKey() (string, error) {
	buf := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", fmt.Errorf("failed to generate opaque object key: %w", err)
	}
	return "obj-" + hex.EncodeToString(buf) + ".zkv", nil
}

// EncryptManifest serializes and encrypts the manifest into a ZKV1 binary blob.
func EncryptManifest(ctx context.Context, vaultKey []byte, m *Manifest, chunkSize uint32, suite uint8, pool *engine.Pool) ([]byte, error) {
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}

	var encBuf bytes.Buffer
	if err := v1.EncryptFile(ctx, vaultKey, bytes.NewReader(raw), &encBuf, int64(len(raw)), chunkSize, suite, pool); err != nil {
		return nil, err
	}
	return encBuf.Bytes(), nil
}

// DecryptManifest decrypts a ZKV1 binary blob and unmarshals the manifest index.
func DecryptManifest(ctx context.Context, vaultKey []byte, ciphertext []byte, pool *engine.Pool) (*Manifest, error) {
	var plainBuf bytes.Buffer
	if err := v1.DecryptFile(ctx, vaultKey, bytes.NewReader(ciphertext), &plainBuf, pool); err != nil {
		return nil, err
	}

	var m Manifest
	if err := json.Unmarshal(plainBuf.Bytes(), &m); err != nil {
		return nil, err
	}
	if m.Files == nil {
		m.Files = make(map[string]FileEntry)
	}
	return &m, nil
}

// LoadManifest reads a local JSON manifest mirror from disk or returns an empty one if missing.
func LoadManifest(path string) (*Manifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return NewManifest(), nil
		}
		return nil, err
	}

	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	if m.Files == nil {
		m.Files = make(map[string]FileEntry)
	}
	return &m, nil
}

// SaveManifest writes the local JSON manifest mirror with owner-only permissions.
func SaveManifest(path string, m *Manifest) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0600)
}

// HashFile computes the hex-encoded SHA-256 digest of a file on disk.
func HashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
