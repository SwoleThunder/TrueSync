package v1

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	MagicBytes   = "ZKV1"
	Version      = 1
	CipherAESGCM = 0x01
	CipherDual   = 0x02
	HeaderSize   = 112 // Total fixed size for v1 header
)

// Header represents the ZKV1 binary header.
type Header struct {
	Magic          [4]byte
	FormatVersion  uint16
	CipherSuite    uint8
	FeatureFlags   uint8
	ChunkSize      uint32
	OriginalSize   uint64
	Salt           [32]byte
	WrappedFileKey [60]byte // 32 byte key + 12 byte nonce + 16 byte tag
}

// Encode serializes the header to big-endian bytes.
func (h *Header) Encode() []byte {
	buf := make([]byte, HeaderSize)
	copy(buf[0:4], h.Magic[:])
	binary.BigEndian.PutUint16(buf[4:6], h.FormatVersion)
	buf[6] = h.CipherSuite
	buf[7] = h.FeatureFlags
	binary.BigEndian.PutUint32(buf[8:12], h.ChunkSize)
	binary.BigEndian.PutUint64(buf[12:20], h.OriginalSize)
	copy(buf[20:52], h.Salt[:])
	copy(buf[52:112], h.WrappedFileKey[:])
	return buf
}

// DecodeHeader deserializes and validates the fixed v1 header bytes.
func DecodeHeader(data []byte) (*Header, error) {
	if len(data) < HeaderSize {
		return nil, fmt.Errorf("insufficient data for header")
	}
	if string(data[0:4]) != MagicBytes {
		return nil, fmt.Errorf("invalid magic bytes")
	}
	h := &Header{}
	copy(h.Magic[:], data[0:4])
	h.FormatVersion = binary.BigEndian.Uint16(data[4:6])
	h.CipherSuite = data[6]
	h.FeatureFlags = data[7]
	h.ChunkSize = binary.BigEndian.Uint32(data[8:12])
	h.OriginalSize = binary.BigEndian.Uint64(data[12:20])
	copy(h.Salt[:], data[20:52])
	copy(h.WrappedFileKey[:], data[52:112])
	return h, nil
}

// DeriveChunkKeyNonce derives a unique subkey and nonce per chunk index and finality flag.
func DeriveChunkKeyNonce(fileKey []byte, salt []byte, chunkIndex uint32, isFinal bool) ([]byte, []byte) {
	info := make([]byte, 5)
	binary.BigEndian.PutUint32(info[0:4], chunkIndex)
	if isFinal {
		info[4] = 1
	} else {
		info[4] = 0
	}

	h := hkdf.New(sha256.New, fileKey, salt, info)

	subKey := make([]byte, 32)
	nonce := make([]byte, 12) // Standard 96-bit nonce for AES-GCM and XChaCha20

	io.ReadFull(h, subKey)
	io.ReadFull(h, nonce)

	return subKey, nonce
}

// EncryptChunk encrypts a single plaintext chunk using the selected cipher suite.
func EncryptChunk(suite uint8, key []byte, nonce []byte, plaintext []byte, aad []byte) ([]byte, error) {
	switch suite {
	case CipherAESGCM:
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		aesgcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		return aesgcm.Seal(nil, nonce, plaintext, aad), nil

	case CipherDual:
		// Dual encryption: AES-256-GCM then XChaCha20-Poly1305
		h := hkdf.New(sha256.New, key, nil, []byte("dual-cipher-split"))
		key1 := make([]byte, 32)
		key2 := make([]byte, 32)
		io.ReadFull(h, key1)
		io.ReadFull(h, key2)

		// First layer: AES-GCM
		block, _ := aes.NewCipher(key1)
		aesgcm, _ := cipher.NewGCM(block)
		mid := aesgcm.Seal(nil, nonce, plaintext, aad)

		// Second layer: XChaCha20-Poly1305
		xchacha, _ := chacha20poly1305.NewX(key2)
		xnonce := make([]byte, 24)
		h2 := hkdf.New(sha256.New, key, nonce, []byte("xchacha-nonce"))
		io.ReadFull(h2, xnonce)

		return xchacha.Seal(nil, xnonce, mid, aad), nil

	default:
		return nil, fmt.Errorf("unsupported cipher suite: 0x%02x", suite)
	}
}

// DecryptChunk decrypts a single ciphertext chunk into a newly allocated plaintext slice.
func DecryptChunk(suite uint8, key []byte, nonce []byte, ciphertext []byte, aad []byte) ([]byte, error) {
	switch suite {
	case CipherAESGCM:
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		aesgcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		return aesgcm.Open(nil, nonce, ciphertext, aad)

	case CipherDual:
		h := hkdf.New(sha256.New, key, nil, []byte("dual-cipher-split"))
		key1 := make([]byte, 32)
		key2 := make([]byte, 32)
		io.ReadFull(h, key1)
		io.ReadFull(h, key2)

		// Second layer first: XChaCha20-Poly1305
		xchacha, _ := chacha20poly1305.NewX(key2)
		xnonce := make([]byte, 24)
		h2 := hkdf.New(sha256.New, key, nonce, []byte("xchacha-nonce"))
		io.ReadFull(h2, xnonce)

		mid, err := xchacha.Open(nil, xnonce, ciphertext, aad)
		if err != nil {
			return nil, fmt.Errorf("xchacha layer failed: %v", err)
		}

		// First layer: AES-GCM
		block, _ := aes.NewCipher(key1)
		aesgcm, _ := cipher.NewGCM(block)
		return aesgcm.Open(nil, nonce, mid, aad)

	default:
		return nil, fmt.Errorf("unsupported cipher suite: 0x%02x", suite)
	}
}

// DecryptChunkInPlace decrypts ciphertext directly into ciphertext[:0] to avoid allocating a second multi-MB buffer.
// Callers must not use ciphertext after calling this function.
func DecryptChunkInPlace(suite uint8, key []byte, nonce []byte, ciphertext []byte, aad []byte) ([]byte, error) {
	switch suite {
	case CipherAESGCM:
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		aesgcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		return aesgcm.Open(ciphertext[:0], nonce, ciphertext, aad)

	case CipherDual:
		h := hkdf.New(sha256.New, key, nil, []byte("dual-cipher-split"))
		key1 := make([]byte, 32)
		key2 := make([]byte, 32)
		io.ReadFull(h, key1)
		io.ReadFull(h, key2)

		xchacha, _ := chacha20poly1305.NewX(key2)
		xnonce := make([]byte, 24)
		h2 := hkdf.New(sha256.New, key, nonce, []byte("xchacha-nonce"))
		io.ReadFull(h2, xnonce)

		mid, err := xchacha.Open(ciphertext[:0], xnonce, ciphertext, aad)
		if err != nil {
			return nil, fmt.Errorf("xchacha layer failed: %v", err)
		}

		block, _ := aes.NewCipher(key1)
		aesgcm, _ := cipher.NewGCM(block)
		return aesgcm.Open(mid[:0], nonce, mid, aad)

	default:
		return nil, fmt.Errorf("unsupported cipher suite: 0x%02x", suite)
	}
}
