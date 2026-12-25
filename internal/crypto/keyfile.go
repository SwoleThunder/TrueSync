package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	keyfileVersion   = 1
	keyfileAAD       = "truesync-keyfile-v1"
	argon2Time       = uint32(3)
	argon2MemoryKiB  = uint32(64 * 1024) // 64 MiB
	argon2Threads    = uint8(4)
	argon2KeyLen     = uint32(32)
	minPassphraseLen = 8
)

// Keyfile stores a passphrase-wrapped MasterKey using Argon2id + AES-256-GCM.
type Keyfile struct {
	Version    int       `json:"version"`
	KDF        string    `json:"kdf"`
	Time       uint32    `json:"time"`
	MemoryKiB  uint32    `json:"memory_kib"`
	Threads    uint8     `json:"threads"`
	Salt       string    `json:"salt"`
	Nonce      string    `json:"nonce"`
	Ciphertext string    `json:"ciphertext"`
	PepperSalt string    `json:"pepper_salt,omitempty"` // Optional random per-vault salt; empty falls back to LegacyPepperSalt
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// SealKeyfile wraps a 32-byte MasterKey with a user passphrase using Argon2id + AES-256-GCM.
func SealKeyfile(masterKey MasterKey, passphrase string) (*Keyfile, error) {
	return SealKeyfileWithPepperSalt(masterKey, passphrase, nil)
}

// SealKeyfileWithPepperSalt wraps a MasterKey and optionally records a per-vault pepper salt alongside it.
func SealKeyfileWithPepperSalt(masterKey MasterKey, passphrase string, pepperSalt []byte) (*Keyfile, error) {
	if len(masterKey) != 32 {
		return nil, fmt.Errorf("invalid master key length: %d", len(masterKey))
	}
	if len(passphrase) < minPassphraseLen {
		return nil, fmt.Errorf("passphrase must be at least %d characters", minPassphraseLen)
	}

	salt := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("failed to generate keyfile salt: %w", err)
	}
	nonce := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("failed to generate keyfile nonce: %w", err)
	}

	kek := argon2.IDKey([]byte(passphrase), salt, argon2Time, argon2MemoryKiB, argon2Threads, argon2KeyLen)
	defer clear(kek)

	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, masterKey, []byte(keyfileAAD))

	var encodedPepperSalt string
	if len(pepperSalt) > 0 {
		encodedPepperSalt = base64.StdEncoding.EncodeToString(pepperSalt)
	}

	now := time.Now().UTC()
	return &Keyfile{
		Version:    keyfileVersion,
		KDF:        "argon2id",
		Time:       argon2Time,
		MemoryKiB:  argon2MemoryKiB,
		Threads:    argon2Threads,
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
		PepperSalt: encodedPepperSalt,
		CreatedAt:  now,
		UpdatedAt:  now,
	}, nil
}

// PepperSaltBytes decodes the optional per-vault pepper salt, returning nil for legacy keyfiles.
func (kf *Keyfile) PepperSaltBytes() ([]byte, error) {
	if kf == nil || kf.PepperSalt == "" {
		return nil, nil
	}
	salt, err := base64.StdEncoding.DecodeString(kf.PepperSalt)
	if err != nil {
		return nil, fmt.Errorf("corrupt keyfile pepper_salt: %w", err)
	}
	return salt, nil
}

// OpenKeyfile derives the Argon2id KEK from passphrase and unwraps the MasterKey.
func OpenKeyfile(kf *Keyfile, passphrase string) (MasterKey, error) {
	if kf == nil || kf.Version != keyfileVersion || kf.KDF != "argon2id" {
		return nil, fmt.Errorf("unsupported keyfile format")
	}

	salt, err := base64.StdEncoding.DecodeString(kf.Salt)
	if err != nil {
		return nil, fmt.Errorf("corrupt keyfile salt: %w", err)
	}
	nonce, err := base64.StdEncoding.DecodeString(kf.Nonce)
	if err != nil {
		return nil, fmt.Errorf("corrupt keyfile nonce: %w", err)
	}
	ct, err := base64.StdEncoding.DecodeString(kf.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("corrupt keyfile ciphertext: %w", err)
	}

	kek := argon2.IDKey([]byte(passphrase), salt, kf.Time, kf.MemoryKiB, kf.Threads, argon2KeyLen)
	defer clear(kek)

	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, nonce, ct, []byte(keyfileAAD))
	if err != nil {
		return nil, fmt.Errorf("incorrect passphrase or tampered keyfile")
	}
	if len(plain) != 32 {
		clear(plain)
		return nil, fmt.Errorf("unwrapped key has invalid length: %d", len(plain))
	}
	return MasterKey(plain), nil
}

// SaveKeyfile atomically writes a keyfile to disk with owner-only 0600 permissions.
func SaveKeyfile(path string, kf *Keyfile) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(kf, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".keyfile-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, path)
}

// LoadKeyfile reads and parses a vault.key file from disk.
func LoadKeyfile(path string) (*Keyfile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var kf Keyfile
	if err := json.Unmarshal(data, &kf); err != nil {
		return nil, fmt.Errorf("invalid keyfile JSON: %w", err)
	}
	return &kf, nil
}

// KeyfileExists returns true when a readable keyfile is present at path.
func KeyfileExists(path string) bool {
	if path == "" {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
