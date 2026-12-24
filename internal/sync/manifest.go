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

// VersionEntry records an archived previous revision of a file.
type VersionEntry struct {
	ObjectKey  string    `json:"object_key"`
	SHA256     string    `json:"sha256"`
	Size       int64     `json:"size"`
	ModTime    int64     `json:"mod_time"`
	SyncedAt   time.Time `json:"synced_at"`
	ArchivedAt time.Time `json:"archived_at"`
}

// TrashEntry holds a soft-deleted file until restored or permanently purged.
type TrashEntry struct {
	ID           string    `json:"id"`
	OriginalPath string    `json:"original_path"`
	Entry        FileEntry `json:"entry"`
	DeletedAt    time.Time `json:"deleted_at"`
}

// DeviceEntry records a paired desktop, mobile, or headless node inside the encrypted manifest.
type DeviceEntry struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Platform string    `json:"platform"`
	Arch     string    `json:"arch"`
	Mode     string    `json:"mode"` // e.g. "server", "desktop", "cli", "mobile"
	AddedAt  time.Time `json:"added_at"`
	LastSeen time.Time `json:"last_seen"`
}

// Manifest stores the full zero-knowledge index of files, folders, favorites, versions, trash, and devices.
type Manifest struct {
	Version   int                       `json:"version"`
	Revision  uint64                    `json:"revision"`
	WriterID  string                    `json:"writer_id,omitempty"`
	UpdatedAt time.Time                 `json:"updated_at"`
	Files     map[string]FileEntry      `json:"files"`
	Dirs      map[string]time.Time      `json:"dirs,omitempty"`
	Favorites map[string]bool           `json:"favorites,omitempty"`
	Versions  map[string][]VersionEntry `json:"versions,omitempty"`
	Trash     map[string]TrashEntry     `json:"trash,omitempty"`
	Devices   map[string]DeviceEntry    `json:"devices,omitempty"`

	baseSnap *Manifest // Deep clone captured when loaded from remote for optimistic 3-way merge
}

// NewManifest returns an initialized empty manifest.
func NewManifest() *Manifest {
	return &Manifest{
		Version:   1,
		UpdatedAt: time.Now().UTC(),
		Files:     make(map[string]FileEntry),
		Dirs:      make(map[string]time.Time),
		Favorites: make(map[string]bool),
		Versions:  make(map[string][]VersionEntry),
		Trash:     make(map[string]TrashEntry),
		Devices:   make(map[string]DeviceEntry),
	}
}

func initManifestMaps(m *Manifest) {
	if m.Files == nil {
		m.Files = make(map[string]FileEntry)
	}
	if m.Dirs == nil {
		m.Dirs = make(map[string]time.Time)
	}
	if m.Favorites == nil {
		m.Favorites = make(map[string]bool)
	}
	if m.Versions == nil {
		m.Versions = make(map[string][]VersionEntry)
	}
	if m.Trash == nil {
		m.Trash = make(map[string]TrashEntry)
	}
	if m.Devices == nil {
		m.Devices = make(map[string]DeviceEntry)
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
	initManifestMaps(&m)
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
	initManifestMaps(&m)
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

// Clone returns a deep copy of the manifest (excluding baseSnap).
func (m *Manifest) Clone() *Manifest {
	if m == nil {
		return NewManifest()
	}
	c := &Manifest{
		Version:   m.Version,
		Revision:  m.Revision,
		WriterID:  m.WriterID,
		UpdatedAt: m.UpdatedAt,
		Files:     make(map[string]FileEntry, len(m.Files)),
		Dirs:      make(map[string]time.Time, len(m.Dirs)),
		Favorites: make(map[string]bool, len(m.Favorites)),
		Versions:  make(map[string][]VersionEntry, len(m.Versions)),
		Trash:     make(map[string]TrashEntry, len(m.Trash)),
		Devices:   make(map[string]DeviceEntry, len(m.Devices)),
	}
	for k, v := range m.Files {
		c.Files[k] = v
	}
	for k, v := range m.Dirs {
		c.Dirs[k] = v
	}
	for k, v := range m.Favorites {
		c.Favorites[k] = v
	}
	for k, v := range m.Versions {
		cp := make([]VersionEntry, len(v))
		copy(cp, v)
		c.Versions[k] = cp
	}
	for k, v := range m.Trash {
		c.Trash[k] = v
	}
	for k, v := range m.Devices {
		c.Devices[k] = v
	}
	return c
}
