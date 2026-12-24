package crypto

import (
	"fmt"
	"io"

	"github.com/zkvault/vault/internal/crypto/v1"
)

// Decoder defines the interface for versioned decryption
type Decoder interface {
	Decrypt(reader io.Reader, writer io.Writer, masterKey []byte) error
}

// VersionDispatcher routes a file to the correct versioned decoder
func VersionDispatcher(reader io.ReadSeeker) (uint16, error) {
	magic := make([]byte, 4)
	if _, err := io.ReadFull(reader, magic); err != nil {
		return 0, err
	}
	if string(magic) != v1.MagicBytes {
		return 0, fmt.Errorf("unrecognized file format")
	}

	versionBuf := make([]byte, 2)
	if _, err := io.ReadFull(reader, versionBuf); err != nil {
		return 0, err
	}
	
	// Reset seeker to start for full header read by codec
	if _, err := reader.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}

	version := uint16(versionBuf[0])<<8 | uint16(versionBuf[1])
	return version, nil
}
