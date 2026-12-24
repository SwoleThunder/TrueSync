package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zkvault/vault/internal/config"
	"github.com/zkvault/vault/internal/crypto"
	"github.com/zkvault/vault/internal/crypto/v1"
	"github.com/zkvault/vault/internal/engine"
	"github.com/zkvault/vault/internal/providers/local"
	"github.com/zkvault/vault/internal/server"
	truesync "github.com/zkvault/vault/internal/sync"
)

func TestPairingAPIAndDeviceRegistry(t *testing.T) {
	tmpRoot := t.TempDir()
	keyfilePath := filepath.Join(tmpRoot, "state", "vault.key")

	mk, err := crypto.GenerateMasterKey()
	if err != nil {
		t.Fatalf("GenerateMasterKey: %v", err)
	}
	const passphrase = "test-device-passphrase"
	kf, err := crypto.SealKeyfile(mk, passphrase)
	if err != nil {
		t.Fatalf("SealKeyfile: %v", err)
	}
	if err := crypto.SaveKeyfile(keyfilePath, kf); err != nil {
		t.Fatalf("SaveKeyfile: %v", err)
	}

	cfg := &config.Config{
		AppTitle:           "TrueSync",
		DefaultCipherSuite: v1.CipherAESGCM,
		MaxWorkers:         2,
		ChunkSizeSmall:     64 * 1024,
		ChunkSizeLarge:     64 * 1024,
		LargeFileThreshold: 10 * 1024 * 1024,
		VaultStoragePath:   filepath.Join(tmpRoot, "state"),
		VaultTempPath:      filepath.Join(tmpRoot, "temp"),
		VaultManifestKey:   "manifest.zkv",
		VaultKeyfilePath:   keyfilePath,
		StorageProvider:    "s3",
		S3Endpoint:         "s3:9000",
		S3Bucket:           "truesync-vault",
		S3Region:           "us-east-1",
		S3AccessKey:        "access123",
		S3SecretKey:        "secret456",
		S3UseSSL:           false,
	}

	provider, err := local.NewLocalProvider(filepath.Join(tmpRoot, "remote"))
	if err != nil {
		t.Fatalf("init local provider: %v", err)
	}
	pool := engine.NewPool(2)
	pool.Start(context.Background())
	t.Cleanup(pool.Close)

	vaultKey := mk.DeriveVaultKey(cfg.PersonalPepper)
	srv := server.NewSessionServer(cfg, provider, pool, vaultKey)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	client := ts.Client()

	// 1. Generate a pairing bundle with endpoint override and passphrase verification.
	pairReq := `{"passphrase":"` + passphrase + `","endpoint":"100.64.0.10:9000","useSSL":true,"ttlMinutes":10}`
	res, err := client.Post(ts.URL+"/api/pair/create", "application/json", strings.NewReader(pairReq))
	if err != nil {
		t.Fatalf("POST /api/pair/create failed: %v", err)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from /api/pair/create, got %d", res.StatusCode)
	}
	var pairResp struct {
		URI          string `json:"uri"`
		PIN          string `json:"pin"`
		QRPngDataURL string `json:"qrPngDataUrl"`
	}
	if err := json.NewDecoder(res.Body).Decode(&pairResp); err != nil {
		t.Fatalf("decode pair response: %v", err)
	}
	res.Body.Close()

	if !strings.HasPrefix(pairResp.URI, crypto.PairingURIPrefix) {
		t.Fatalf("unexpected pairing URI: %s", pairResp.URI)
	}
	if !strings.HasPrefix(pairResp.QRPngDataURL, "data:image/png;base64,") {
		t.Fatalf("expected base64 PNG QR data URL")
	}

	payload, unwrappedMK, err := crypto.OpenPairingBundle(pairResp.URI, pairResp.PIN)
	if err != nil {
		t.Fatalf("OpenPairingBundle failed: %v", err)
	}
	if !bytes.Equal(unwrappedMK, mk) {
		t.Fatalf("unwrapped master key mismatch")
	}
	if payload.S3Endpoint != "100.64.0.10:9000" || !payload.S3UseSSL || payload.S3Bucket != "truesync-vault" {
		t.Fatalf("paired payload overrides mismatch: %+v", payload)
	}

	// 2. Register, list, and delete a device via /api/devices.
	regRes, err := client.Post(ts.URL+"/api/devices", "application/json", strings.NewReader(`{"name":"Home Linux Box","mode":"desktop"}`))
	if err != nil {
		t.Fatalf("POST /api/devices failed: %v", err)
	}
	var regDev truesync.DeviceEntry
	if err := json.NewDecoder(regRes.Body).Decode(&regDev); err != nil {
		t.Fatalf("decode registered device: %v", err)
	}
	regRes.Body.Close()
	if regDev.ID == "" || regDev.Name != "Home Linux Box" || regDev.Mode != "desktop" {
		t.Fatalf("unexpected registered device: %+v", regDev)
	}

	listRes, err := client.Get(ts.URL + "/api/devices")
	if err != nil {
		t.Fatalf("GET /api/devices failed: %v", err)
	}
	var listResp struct {
		CurrentDeviceID string                 `json:"currentDeviceId"`
		Devices         []truesync.DeviceEntry `json:"devices"`
	}
	if err := json.NewDecoder(listRes.Body).Decode(&listResp); err != nil {
		t.Fatalf("decode devices list: %v", err)
	}
	listRes.Body.Close()
	if len(listResp.Devices) != 1 || listResp.Devices[0].ID != regDev.ID {
		t.Fatalf("expected 1 registered device, got %+v", listResp.Devices)
	}

	delReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/devices?id="+regDev.ID, nil)
	delRes, err := client.Do(delReq)
	if err != nil {
		t.Fatalf("DELETE /api/devices failed: %v", err)
	}
	delRes.Body.Close()
	if delRes.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on device delete, got %d", delRes.StatusCode)
	}
}
