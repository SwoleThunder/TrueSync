package crypto

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
)

// MasterKey represents the 256-bit vault master key
type MasterKey []byte

// GenerateMasterKey creates a new random 256-bit key
func GenerateMasterKey() (MasterKey, error) {
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, err
	}
	return MasterKey(key), nil
}

// ToRecoveryCode converts the key to a human-friendly formatted string
func (m MasterKey) ToRecoveryCode() string {
	encoded := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(m)
	var parts []string
	for i := 0; i < len(encoded); i += 4 {
		end := i + 4
		if end > len(encoded) {
			end = len(encoded)
		}
		parts = append(parts, encoded[i:end])
	}
	return strings.Join(parts, "-")
}

// ParseRecoveryCode reconstructs a MasterKey from a string
func ParseRecoveryCode(code string) (MasterKey, error) {
	clean := strings.ReplaceAll(code, "-", "")
	clean = strings.ToUpper(clean)
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("invalid recovery code format: %v", err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("invalid key length: expected 32 bytes, got %d", len(key))
	}
	return MasterKey(key), nil
}

// DeriveVaultKey mixes the MasterKey with an optional personal pepper
func (m MasterKey) DeriveVaultKey(pepper string) []byte {
	if pepper == "" {
		// Return an independent copy so clearing the derived key never zeroes MasterKey.
		return append([]byte(nil), m...)
	}

	// Use Argon2id to strengthen the pepper before mixing
	// These parameters are for key derivation from a short pepper, not password hashing
	salt := []byte("zkvault-pepper-salt")
	pepperHash := argon2.IDKey([]byte(pepper), salt, 1, 64*1024, 4, 32)

	// Mix via HKDF
	hkdfSource := hkdf.New(sha256.New, m, pepperHash, []byte("zkvault-master-derivation"))
	derived := make([]byte, 32)
	if _, err := io.ReadFull(hkdfSource, derived); err != nil {
		// This should practically never happen with crypto/rand
		panic("hkdf derivation failed: " + err.Error())
	}
	return derived
}
