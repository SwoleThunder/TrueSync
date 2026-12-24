package integration

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/zkvault/vault/internal/crypto"
)

func TestArgon2idKeyfileSealOpenAndRekey(t *testing.T) {
	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "vault.key")

	mk, err := crypto.GenerateMasterKey()
	if err != nil {
		t.Fatalf("GenerateMasterKey: %v", err)
	}

	// 1. Reject short passphrases.
	if _, err := crypto.SealKeyfile(mk, "short"); err == nil {
		t.Fatal("expected error for passphrase shorter than 8 characters")
	}

	// 2. Seal, save, reload, and verify wrong passphrase fails.
	kf, err := crypto.SealKeyfile(mk, "initial-strong-passphrase")
	if err != nil {
		t.Fatalf("SealKeyfile: %v", err)
	}
	if err := crypto.SaveKeyfile(keyPath, kf); err != nil {
		t.Fatalf("SaveKeyfile: %v", err)
	}

	loaded, err := crypto.LoadKeyfile(keyPath)
	if err != nil {
		t.Fatalf("LoadKeyfile: %v", err)
	}
	if _, err := crypto.OpenKeyfile(loaded, "wrong-passphrase"); err == nil {
		t.Fatal("expected decryption failure with wrong passphrase")
	}

	// 3. Unwrap with correct passphrase and confirm byte-for-byte MasterKey match.
	unwrapped, err := crypto.OpenKeyfile(loaded, "initial-strong-passphrase")
	if err != nil {
		t.Fatalf("OpenKeyfile: %v", err)
	}
	if !bytes.Equal(unwrapped, mk) {
		t.Fatal("unwrapped master key does not match original")
	}

	// 4. Rekey with a new passphrase and confirm old passphrase stops working while MasterKey stays identical.
	rotated, err := crypto.SealKeyfile(unwrapped, "rotated-strong-passphrase")
	if err != nil {
		t.Fatalf("SealKeyfile rotate: %v", err)
	}
	if err := crypto.SaveKeyfile(keyPath, rotated); err != nil {
		t.Fatalf("SaveKeyfile rotate: %v", err)
	}

	reloaded, err := crypto.LoadKeyfile(keyPath)
	if err != nil {
		t.Fatalf("LoadKeyfile rotated: %v", err)
	}
	if _, err := crypto.OpenKeyfile(reloaded, "initial-strong-passphrase"); err == nil {
		t.Fatal("old passphrase should fail after rekey")
	}
	unwrapped2, err := crypto.OpenKeyfile(reloaded, "rotated-strong-passphrase")
	if err != nil {
		t.Fatalf("OpenKeyfile rotated: %v", err)
	}
	if !bytes.Equal(unwrapped2, mk) {
		t.Fatal("rotated master key mismatch")
	}
}
