package engine

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
)

// CalculateSHA256 returns the hex-encoded SHA-256 hash of a file
func CalculateSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}

	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

// VerifyIntegrity compares two files byte-for-byte
func VerifyIntegrity(path1, path2 string) (bool, error) {
	f1, err := os.Open(path1)
	if err != nil {
		return false, err
	}
	defer f1.Close()

	f2, err := os.Open(path2)
	if err != nil {
		return false, err
	}
	defer f2.Close()

	stat1, err := f1.Stat()
	if err != nil {
		return false, err
	}
	stat2, err := f2.Stat()
	if err != nil {
		return false, err
	}

	if stat1.Size() != stat2.Size() {
		return false, nil
	}

	b1 := make([]byte, 32*1024)
	b2 := make([]byte, 32*1024)

	for {
		n1, err1 := f1.Read(b1)
		n2, err2 := f2.Read(b2)

		if n1 != n2 || string(b1[:n1]) != string(b2[:n2]) {
			return false, nil
		}

		if err1 == io.EOF && err2 == io.EOF {
			return true, nil
		}

		if err1 != nil || err2 != nil {
			return false, fmt.Errorf("read error during verification: f1=%v, f2=%v", err1, err2)
		}
	}
}
