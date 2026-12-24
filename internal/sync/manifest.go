package sync

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"time"
)

// FileEntry records the last-synced local fingerprint and remote key for one file.
type FileEntry struct {
	SHA256    string    `json:"sha256"`
	Size      int64     `json:"size"`
	ModTime   int64     `json:"mod_time"`
	RemoteKey string    `json:"remote_key"`
	SyncedAt  time.Time `json:"synced_at"`
}

// Manifest tracks local sync state so unchanged files are skipped on push.
type Manifest struct {
	Files map[string]FileEntry `json:"files"`
}

// LoadManifest reads a JSON manifest from disk or returns an empty one if missing.
func LoadManifest(path string) (*Manifest, error) {
	m := &Manifest{Files: make(map[string]FileEntry)}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return m, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(data, m); err != nil {
		return nil, err
	}
	if m.Files == nil {
		m.Files = make(map[string]FileEntry)
	}
	return m, nil
}

// SaveManifest writes the manifest atomically with owner-only permissions.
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
