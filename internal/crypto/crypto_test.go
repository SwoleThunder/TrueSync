package crypto

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	v1 "github.com/zkvault/vault/internal/crypto/v1"
)

func TestMasterKeyRecoveryCodeAndPepperMigration(t *testing.T) {
	mk, err := GenerateMasterKey()
	if err != nil {
		t.Fatalf("GenerateMasterKey failed: %v", err)
	}
	if len(mk) != 32 {
		t.Fatalf("expected 32-byte key, got %d", len(mk))
	}

	// Recovery code round-trip (case-insensitive and dash-insensitive).
	code := mk.ToRecoveryCode()
	parsed, err := ParseRecoveryCode(strings.ToLower(strings.ReplaceAll(code, "-", "")))
	if err != nil {
		t.Fatalf("ParseRecoveryCode failed: %v", err)
	}
	if !bytes.Equal(mk, parsed) {
		t.Fatal("parsed recovery code did not match original MasterKey")
	}
	if _, err := ParseRecoveryCode("NOT-VALID-BASE32!!!"); err == nil {
		t.Fatal("expected error for invalid recovery code")
	}

	// Empty pepper must return an independent copy so zeroing it never wipes MasterKey.
	noPepper := mk.DeriveVaultKey("")
	clear(noPepper)
	if bytes.Equal(mk, make([]byte, 32)) {
		t.Fatal("clearing derived key unexpectedly zeroed MasterKey")
	}

	// Legacy fixed-salt derivation matches DeriveVaultKeyWithSalt(pepper, nil).
	legacy1 := mk.DeriveVaultKey("family-pepper")
	legacy2 := mk.DeriveVaultKeyWithSalt("family-pepper", nil)
	if !bytes.Equal(legacy1, legacy2) {
		t.Fatal("legacy fixed-salt derivation mismatch")
	}

	// Random per-vault salt must derive a distinct VaultKey.
	salt, err := GeneratePepperSalt()
	if err != nil || len(salt) != 32 {
		t.Fatalf("GeneratePepperSalt failed: len=%d err=%v", len(salt), err)
	}
	perVault := mk.DeriveVaultKeyWithSalt("family-pepper", salt)
	if bytes.Equal(legacy1, perVault) {
		t.Fatal("per-vault pepper salt should derive a distinct VaultKey from legacy salt")
	}
}

func TestKeyfileSealOpenSaveAndPepperSalt(t *testing.T) {
	mk, err := GenerateMasterKey()
	if err != nil {
		t.Fatalf("GenerateMasterKey failed: %v", err)
	}

	if _, err := SealKeyfile(mk, "short"); err == nil {
		t.Fatal("expected error for passphrase shorter than 8 chars")
	}

	pepperSalt, err := GeneratePepperSalt()
	if err != nil {
		t.Fatalf("GeneratePepperSalt failed: %v", err)
	}
	kf, err := SealKeyfileWithPepperSalt(mk, "correct-horse-battery", pepperSalt)
	if err != nil {
		t.Fatalf("SealKeyfileWithPepperSalt failed: %v", err)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "vault.key")
	if err := SaveKeyfile(path, kf); err != nil {
		t.Fatalf("SaveKeyfile failed: %v", err)
	}
	if !KeyfileExists(path) {
		t.Fatal("expected KeyfileExists to return true")
	}

	// Verify owner-only 0600 permissions.
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat keyfile failed: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Fatalf("expected 0600 permissions, got %04o", perm)
	}

	loaded, err := LoadKeyfile(path)
	if err != nil {
		t.Fatalf("LoadKeyfile failed: %v", err)
	}
	gotSalt, err := loaded.PepperSaltBytes()
	if err != nil || !bytes.Equal(gotSalt, pepperSalt) {
		t.Fatalf("PepperSaltBytes mismatch: err=%v", err)
	}

	unwrapped, err := OpenKeyfile(loaded, "correct-horse-battery")
	if err != nil {
		t.Fatalf("OpenKeyfile failed: %v", err)
	}
	if !bytes.Equal(unwrapped, mk) {
		t.Fatal("unwrapped MasterKey mismatch")
	}

	if _, err := OpenKeyfile(loaded, "wrong-passphrase-123"); err == nil {
		t.Fatal("expected error opening keyfile with wrong passphrase")
	}

	// Legacy keyfile without pepper_salt decodes cleanly with nil salt.
	legacyKF, err := SealKeyfile(mk, "correct-horse-battery")
	if err != nil {
		t.Fatalf("SealKeyfile failed: %v", err)
	}
	legacySalt, err := legacyKF.PepperSaltBytes()
	if err != nil || legacySalt != nil {
		t.Fatalf("expected nil legacy pepper salt, got %v (err=%v)", legacySalt, err)
	}
}

func TestVersionDispatcher(t *testing.T) {
	hdr := make([]byte, v1.HeaderSize)
	copy(hdr[0:4], v1.MagicBytes)
	binary.BigEndian.PutUint16(hdr[4:6], v1.Version)

	r := bytes.NewReader(hdr)
	ver, err := VersionDispatcher(r)
	if err != nil {
		t.Fatalf("VersionDispatcher failed: %v", err)
	}
	if ver != v1.Version {
		t.Fatalf("expected version %d, got %d", v1.Version, ver)
	}
	if pos, _ := r.Seek(0, 1); pos != 0 {
		t.Fatalf("expected VersionDispatcher to rewind reader to offset 0, got %d", pos)
	}

	if _, err := VersionDispatcher(bytes.NewReader([]byte("NOPE01"))); err == nil {
		t.Fatal("expected error for invalid magic bytes")
	}
}
