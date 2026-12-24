package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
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
)

func TestKeyInfoRekeyAndRotateAPI(t *testing.T) {
	tmpRoot := t.TempDir()
	keyfilePath := filepath.Join(tmpRoot, "state", "vault.key")

	oldMK, err := crypto.GenerateMasterKey()
	if err != nil {
		t.Fatalf("GenerateMasterKey: %v", err)
	}
	const pass1 = "initial-passphrase-123"
	const pass2 = "rotated-passphrase-456"

	kf, err := crypto.SealKeyfile(oldMK, pass1)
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
		StorageProvider:    "local",
	}

	prov, err := local.NewLocalProvider(filepath.Join(tmpRoot, "remote"))
	if err != nil {
		t.Fatalf("NewLocalProvider: %v", err)
	}
	pool := engine.NewPool(2)
	pool.Start(context.Background())
	t.Cleanup(pool.Close)

	srv := server.NewSessionServer(cfg, prov, pool, oldMK.DeriveVaultKey(cfg.PersonalPepper))
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	client := ts.Client()

	// Seed a file into the vault via PUT /api/upload.
	secretDoc := []byte("sensitive-document-before-rotation")
	putReq, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/upload?path=docs/secret.txt", bytes.NewReader(secretDoc))
	putRes, err := client.Do(putReq)
	if err != nil || putRes.StatusCode != http.StatusCreated {
		t.Fatalf("seed upload failed: err=%v status=%v", err, putRes)
	}
	putRes.Body.Close()

	// 1. Check /api/key/info.
	infoRes, err := client.Get(ts.URL + "/api/key/info")
	if err != nil || infoRes.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/key/info failed: %v", err)
	}
	var info map[string]any
	_ = json.NewDecoder(infoRes.Body).Decode(&info)
	infoRes.Body.Close()
	if info["hasKeyfile"] != true || info["kdf"] != "argon2id" || info["keyFingerprint"] == "" {
		t.Fatalf("unexpected /api/key/info payload: %+v", info)
	}
	oldFP := info["keyFingerprint"].(string)

	// 2. Rekey passphrase from pass1 -> pass2 via /api/key/rekey.
	rekeyBody := `{"currentPassphrase":"` + pass1 + `","newPassphrase":"` + pass2 + `"}`
	rekeyRes, err := client.Post(ts.URL+"/api/key/rekey", "application/json", strings.NewReader(rekeyBody))
	if err != nil || rekeyRes.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/key/rekey failed: err=%v status=%v", err, rekeyRes)
	}
	rekeyRes.Body.Close()

	reloadedKF, err := crypto.LoadKeyfile(keyfilePath)
	if err != nil {
		t.Fatalf("LoadKeyfile after rekey: %v", err)
	}
	if _, err := crypto.OpenKeyfile(reloadedKF, pass1); err == nil {
		t.Fatalf("old passphrase should fail after rekey")
	}
	if _, err := crypto.OpenKeyfile(reloadedKF, pass2); err != nil {
		t.Fatalf("new passphrase should unlock after rekey: %v", err)
	}

	// 3. Rotate Master Key / Recovery Code via /api/key/rotate.
	rotBody := `{"currentPassphrase":"` + pass2 + `"}`
	rotRes, err := client.Post(ts.URL+"/api/key/rotate", "application/json", strings.NewReader(rotBody))
	if err != nil || rotRes.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/key/rotate failed: err=%v status=%v", err, rotRes)
	}
	var rotResp struct {
		Rotated        bool   `json:"rotated"`
		RecoveryCode   string `json:"recoveryCode"`
		KeyFingerprint string `json:"keyFingerprint"`
	}
	_ = json.NewDecoder(rotRes.Body).Decode(&rotResp)
	rotRes.Body.Close()

	if !rotResp.Rotated || rotResp.RecoveryCode == "" || rotResp.KeyFingerprint == oldFP {
		t.Fatalf("unexpected rotate response: %+v", rotResp)
	}

	// 4. Confirm the active session immediately serves decrypted content under the new key.
	dlRes, err := client.Get(ts.URL + "/api/download?path=docs/secret.txt")
	if err != nil || dlRes.StatusCode != http.StatusOK {
		t.Fatalf("download after rotation failed: err=%v status=%v", err, dlRes)
	}
	gotDoc, _ := io.ReadAll(dlRes.Body)
	dlRes.Body.Close()
	if !bytes.Equal(gotDoc, secretDoc) {
		t.Fatalf("downloaded file mismatch after rotation")
	}

	// 5. Lock and verify unlock works with pass2 (updated vault.key) and rejects old recovery code.
	_, _ = client.Post(ts.URL+"/api/session/lock", "application/json", nil)

	badUnlock, _ := client.Post(ts.URL+"/api/session/unlock", "application/json",
		strings.NewReader(`{"recoveryCode":"`+oldMK.ToRecoveryCode()+`"}`))
	if badUnlock.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected old recovery code to fail unlock after rotation, got %d", badUnlock.StatusCode)
	}
	badUnlock.Body.Close()

	goodUnlock, _ := client.Post(ts.URL+"/api/session/unlock", "application/json",
		strings.NewReader(`{"passphrase":"`+pass2+`"}`))
	if goodUnlock.StatusCode != http.StatusOK {
		t.Fatalf("expected updated vault.key + pass2 to unlock after rotation, got %d", goodUnlock.StatusCode)
	}
	goodUnlock.Body.Close()
}
