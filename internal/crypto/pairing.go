package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	PairingURIPrefix   = "truesync://link/v1/"
	pairingWireVersion = byte(1)
	pairingAAD         = "truesync-pairing-v1"
	pairingSaltLen     = 16
	pairingNonceLen    = 12
	pairingMinPINLen   = 6
	pairingArgonTime   = uint32(3)
	pairingArgonMemKiB = uint32(64 * 1024) // 64 MiB
	pairingArgonThread = uint8(4)
	pairingKeyLen      = uint32(32)
)

var (
	// ErrPairingExpired indicates the pairing bundle's expiration timestamp has passed.
	ErrPairingExpired = errors.New("pairing bundle has expired")
)

// PairingPayload holds the zero-knowledge storage connection details and MasterKey
// serialized with compact keys to keep QR codes dense-free and fast to scan.
type PairingPayload struct {
	Version            int    `json:"v"`
	MasterKeyB64       string `json:"mk"`
	PersonalPepper     string `json:"pp,omitempty"`
	StorageProvider    string `json:"sp"`
	S3Endpoint         string `json:"se,omitempty"`
	S3Bucket           string `json:"sb,omitempty"`
	S3Region           string `json:"sr,omitempty"`
	S3AccessKey        string `json:"ak,omitempty"`
	S3SecretKey        string `json:"sk,omitempty"`
	S3UseSSL           bool   `json:"ssl,omitempty"`
	VaultManifestKey   string `json:"mf,omitempty"`
	DefaultCipherSuite byte   `json:"cs,omitempty"`
	IssuedAt           int64  `json:"iat"`
	ExpiresAt          int64  `json:"exp,omitempty"`
}

// GeneratePairingPIN returns a cryptographically random 6-digit numeric PIN.
func GeneratePairingPIN() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", fmt.Errorf("failed generating pairing PIN: %w", err)
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

// SealPairingBundle encrypts a PairingPayload with pin using Argon2id + AES-256-GCM
// and returns a portable truesync://link/v1/... URI suitable for QR codes or CLI paste.
func SealPairingBundle(payload PairingPayload, masterKey MasterKey, pin string, ttl time.Duration) (string, error) {
	if len(masterKey) != 32 {
		return "", fmt.Errorf("invalid master key length: %d", len(masterKey))
	}
	cleanPIN := strings.TrimSpace(pin)
	if len(cleanPIN) < pairingMinPINLen {
		return "", fmt.Errorf("pairing PIN must be at least %d characters", pairingMinPINLen)
	}

	now := time.Now().UTC()
	payload.Version = 1
	payload.MasterKeyB64 = base64.RawStdEncoding.EncodeToString(masterKey)
	payload.IssuedAt = now.Unix()
	if ttl > 0 {
		payload.ExpiresAt = now.Add(ttl).Unix()
	}

	rawJSON, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("failed serializing pairing payload: %w", err)
	}
	defer clear(rawJSON)

	salt := make([]byte, pairingSaltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", fmt.Errorf("failed generating pairing salt: %w", err)
	}
	nonce := make([]byte, pairingNonceLen)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("failed generating pairing nonce: %w", err)
	}

	kek := argon2.IDKey([]byte(cleanPIN), salt, pairingArgonTime, pairingArgonMemKiB, pairingArgonThread, pairingKeyLen)
	defer clear(kek)

	block, err := aes.NewCipher(kek)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	ct := gcm.Seal(nil, nonce, rawJSON, []byte(pairingAAD))

	// Binary envelope: version(1) || salt(16) || nonce(12) || ciphertext+tag
	envelope := make([]byte, 0, 1+pairingSaltLen+pairingNonceLen+len(ct))
	envelope = append(envelope, pairingWireVersion)
	envelope = append(envelope, salt...)
	envelope = append(envelope, nonce...)
	envelope = append(envelope, ct...)

	return PairingURIPrefix + base64.RawURLEncoding.EncodeToString(envelope), nil
}

// OpenPairingBundle decrypts a truesync://link/v1/... URI using pin and returns the
// verified PairingPayload and raw 32-byte MasterKey.
func OpenPairingBundle(uri string, pin string) (PairingPayload, MasterKey, error) {
	return openPairingBundleAt(uri, pin, time.Now().UTC())
}

// openPairingBundleAt verifies and decrypts a pairing URI against an explicit clock timestamp.
func openPairingBundleAt(uri string, pin string, now time.Time) (PairingPayload, MasterKey, error) {
	trimmed := strings.TrimSpace(uri)
	if !strings.HasPrefix(trimmed, PairingURIPrefix) {
		return PairingPayload{}, nil, fmt.Errorf("invalid pairing link: must start with %s", PairingURIPrefix)
	}
	encoded := strings.TrimPrefix(trimmed, PairingURIPrefix)
	envelope, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return PairingPayload{}, nil, fmt.Errorf("corrupt pairing link encoding: %w", err)
	}

	minLen := 1 + pairingSaltLen + pairingNonceLen + 16
	if len(envelope) < minLen {
		return PairingPayload{}, nil, fmt.Errorf("corrupt pairing link: payload too short")
	}
	if envelope[0] != pairingWireVersion {
		return PairingPayload{}, nil, fmt.Errorf("unsupported pairing link version: %d", envelope[0])
	}

	salt := envelope[1 : 1+pairingSaltLen]
	nonce := envelope[1+pairingSaltLen : 1+pairingSaltLen+pairingNonceLen]
	ct := envelope[1+pairingSaltLen+pairingNonceLen:]

	cleanPIN := strings.TrimSpace(pin)
	kek := argon2.IDKey([]byte(cleanPIN), salt, pairingArgonTime, pairingArgonMemKiB, pairingArgonThread, pairingKeyLen)
	defer clear(kek)

	block, err := aes.NewCipher(kek)
	if err != nil {
		return PairingPayload{}, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return PairingPayload{}, nil, err
	}

	rawJSON, err := gcm.Open(nil, nonce, ct, []byte(pairingAAD))
	if err != nil {
		return PairingPayload{}, nil, fmt.Errorf("incorrect pairing PIN or tampered link")
	}
	defer clear(rawJSON)

	var payload PairingPayload
	if err := json.Unmarshal(rawJSON, &payload); err != nil {
		return PairingPayload{}, nil, fmt.Errorf("corrupt pairing payload JSON: %w", err)
	}
	if payload.Version != 1 {
		return PairingPayload{}, nil, fmt.Errorf("unsupported pairing payload version: %d", payload.Version)
	}
	if payload.ExpiresAt > 0 && now.UTC().Unix() >= payload.ExpiresAt {
		return PairingPayload{}, nil, ErrPairingExpired
	}

	mkBytes, err := base64.RawStdEncoding.DecodeString(payload.MasterKeyB64)
	if err != nil || len(mkBytes) != 32 {
		clear(mkBytes)
		return PairingPayload{}, nil, fmt.Errorf("invalid master key inside pairing payload")
	}

	// Scrub encoded key from returned metadata struct so callers hold key material strictly in MasterKey.
	payload.MasterKeyB64 = ""
	return payload, MasterKey(mkBytes), nil
}
