package crypto

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestPairingBundleRoundTripAndSecurity(t *testing.T) {
	mk, err := GenerateMasterKey()
	if err != nil {
		t.Fatalf("GenerateMasterKey failed: %v", err)
	}

	pin, err := GeneratePairingPIN()
	if err != nil {
		t.Fatalf("GeneratePairingPIN failed: %v", err)
	}
	if len(pin) != 6 {
		t.Fatalf("expected 6-digit PIN, got %q", pin)
	}

	in := PairingPayload{
		PersonalPepper:     "optional-pepper",
		StorageProvider:    "s3",
		S3Endpoint:         "s3.example.com:9000",
		S3Bucket:           "truesync-vault",
		S3Region:           "us-east-1",
		S3AccessKey:        "AKIAEXAMPLE",
		S3SecretKey:        "SECRETEXAMPLE123456",
		S3UseSSL:           true,
		VaultManifestKey:   "manifest.zkv",
		DefaultCipherSuite: 1,
	}

	uri, err := SealPairingBundle(in, mk, pin, 15*time.Minute)
	if err != nil {
		t.Fatalf("SealPairingBundle failed: %v", err)
	}
	if !strings.HasPrefix(uri, PairingURIPrefix) {
		t.Fatalf("unexpected URI prefix: %s", uri)
	}
	// Ensure compact length stays comfortable for mobile QR cameras (< 700 chars).
	if len(uri) > 700 {
		t.Fatalf("pairing URI too long for compact QR scanning: %d chars", len(uri))
	}

	out, gotMK, err := OpenPairingBundle(uri, pin)
	if err != nil {
		t.Fatalf("OpenPairingBundle failed: %v", err)
	}
	if !bytes.Equal(gotMK, mk) {
		t.Fatalf("unwrapped MasterKey mismatch")
	}
	if out.S3Endpoint != in.S3Endpoint || out.S3Bucket != in.S3Bucket || out.S3AccessKey != in.S3AccessKey || out.S3SecretKey != in.S3SecretKey || !out.S3UseSSL {
		t.Fatalf("unwrapped storage config mismatch: %+v", out)
	}
	if out.MasterKeyB64 != "" {
		t.Fatalf("expected MasterKeyB64 to be scrubbed from returned metadata struct")
	}

	// Wrong PIN must fail authentication.
	if _, _, err := OpenPairingBundle(uri, "000000"); err == nil && pin != "000000" {
		t.Fatalf("expected wrong PIN to fail decryption")
	}

	// Tampered URI must fail authentication.
	tampered := uri[:len(uri)-2] + "AA"
	if tampered == uri {
		tampered = uri[:len(uri)-2] + "BB"
	}
	if _, _, err := OpenPairingBundle(tampered, pin); err == nil {
		t.Fatalf("expected tampered URI to fail decryption")
	}
}

func TestPairingBundleExpiration(t *testing.T) {
	mk, _ := GenerateMasterKey()
	uri, err := SealPairingBundle(PairingPayload{StorageProvider: "local"}, mk, "123456", 5*time.Minute)
	if err != nil {
		t.Fatalf("SealPairingBundle failed: %v", err)
	}

	// Before expiry: succeeds.
	if _, _, err := openPairingBundleAt(uri, "123456", time.Now().UTC().Add(2*time.Minute)); err != nil {
		t.Fatalf("expected valid bundle before expiry, got %v", err)
	}

	// Past expiry: rejected with ErrPairingExpired.
	_, _, err = openPairingBundleAt(uri, "123456", time.Now().UTC().Add(10*time.Minute))
	if !errors.Is(err, ErrPairingExpired) {
		t.Fatalf("expected ErrPairingExpired, got %v", err)
	}
}
