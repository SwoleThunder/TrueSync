package integration

import (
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
	truesync "github.com/zkvault/vault/internal/sync"
)

func TestSessionLockedBootKeyfileUnlockAndLock(t *testing.T) {
	tmpRoot := t.TempDir()
	remoteDir := filepath.Join(tmpRoot, "remote")
	keyfilePath := filepath.Join(tmpRoot, "vault.key")

	cfg := &config.Config{
		AppTitle:             "TrueSync",
		DefaultCipherSuite:   v1.CipherAESGCM,
		MaxWorkers:           2,
		ChunkSizeSmall:       1024 * 1024,
		ChunkSizeLarge:       4 * 1024 * 1024,
		LargeFileThreshold:   100 * 1024 * 1024,
		VaultStoragePath:     filepath.Join(tmpRoot, "state"),
		VaultTempPath:        filepath.Join(tmpRoot, "temp"),
		VaultManifestKey:     "manifest.zkv",
		VaultKeyfilePath:     keyfilePath,
		ServeIdleLockMinutes: 30,
		StorageProvider:      "local",
	}

	provider, err := local.NewLocalProvider(remoteDir)
	if err != nil {
		t.Fatalf("init local provider: %v", err)
	}
	masterKey, err := crypto.GenerateMasterKey()
	if err != nil {
		t.Fatalf("generate master key: %v", err)
	}
	recoveryCode := masterKey.ToRecoveryCode()

	ctx := context.Background()
	pool := engine.NewPool(2)
	pool.Start(ctx)
	defer pool.Close()

	// Seed one file so unlock verification validates against a real encrypted manifest.
	seed := truesync.NewSyncer(cfg, provider, masterKey.DeriveVaultKey(""), pool)
	if _, err := seed.PutBytes(ctx, "secret.txt", []byte("zero-knowledge-session-ok")); err != nil {
		t.Fatalf("seed PutBytes: %v", err)
	}

	// Start server in LOCKED mode (nil initial key).
	srv := server.NewSessionServer(cfg, provider, pool, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	client := ts.Client()

	postJSON := func(path, body string) *http.Response {
		t.Helper()
		res, err := client.Post(ts.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		return res
	}

	// 1. Locked-by-default blocks /api/files and /dav/ with 423 Locked.
	res, _ := client.Get(ts.URL + "/api/files")
	res.Body.Close()
	if res.StatusCode != http.StatusLocked {
		t.Fatalf("expected 423 Locked on /api/files while locked, got %d", res.StatusCode)
	}

	davReq, _ := http.NewRequest("PROPFIND", ts.URL+"/dav/", nil)
	res, _ = client.Do(davReq)
	res.Body.Close()
	if res.StatusCode != http.StatusLocked {
		t.Fatalf("expected 423 Locked on /dav/ while locked, got %d", res.StatusCode)
	}

	// 2. Save Argon2id vault.key via /api/session/keyfile.
	res = postJSON("/api/session/keyfile", `{"recoveryCode":"`+recoveryCode+`","passphrase":"my-vault-passphrase"}`)
	res.Body.Close()
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 creating keyfile, got %d", res.StatusCode)
	}

	// 3. Wrong passphrase and wrong recovery code are rejected with 401.
	res = postJSON("/api/session/unlock", `{"passphrase":"wrong-passphrase"}`)
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong passphrase, got %d", res.StatusCode)
	}

	otherKey, _ := crypto.GenerateMasterKey()
	res = postJSON("/api/session/unlock", `{"recoveryCode":"`+otherKey.ToRecoveryCode()+`"}`)
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on mismatched recovery code, got %d", res.StatusCode)
	}

	// 4. Correct passphrase unlocks session and serves decrypted file.
	res = postJSON("/api/session/unlock", `{"passphrase":"my-vault-passphrase"}`)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on correct passphrase unlock, got %d", res.StatusCode)
	}

	res, _ = client.Get(ts.URL + "/api/download?path=secret.txt")
	got, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || string(got) != "zero-knowledge-session-ok" {
		t.Fatalf("download after unlock mismatch: status=%d body=%q", res.StatusCode, string(got))
	}

	// 5. Manual lock wipes key and returns 423 Locked again.
	res = postJSON("/api/session/lock", `{}`)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on lock, got %d", res.StatusCode)
	}

	res, _ = client.Get(ts.URL + "/api/session/status")
	var st struct {
		Locked     bool `json:"locked"`
		HasKeyfile bool `json:"hasKeyfile"`
	}
	_ = json.NewDecoder(res.Body).Decode(&st)
	res.Body.Close()
	if !st.Locked || !st.HasKeyfile {
		t.Fatalf("expected locked=true hasKeyfile=true, got %+v", st)
	}

	res, _ = client.Get(ts.URL + "/api/files")
	res.Body.Close()
	if res.StatusCode != http.StatusLocked {
		t.Fatalf("expected 423 Locked after manual lock, got %d", res.StatusCode)
	}
}

func TestFirstRunSetupCreateAndUnlock(t *testing.T) {
	tmpRoot := t.TempDir()
	remoteDir := filepath.Join(tmpRoot, "remote")
	keyfilePath := filepath.Join(tmpRoot, "vault.key")

	cfg := &config.Config{
		AppTitle:             "TrueSync",
		DefaultCipherSuite:   v1.CipherAESGCM,
		MaxWorkers:           2,
		ChunkSizeSmall:       1024 * 1024,
		ChunkSizeLarge:       4 * 1024 * 1024,
		LargeFileThreshold:   100 * 1024 * 1024,
		VaultStoragePath:     filepath.Join(tmpRoot, "state"),
		VaultTempPath:        filepath.Join(tmpRoot, "temp"),
		VaultManifestKey:     "manifest.zkv",
		VaultKeyfilePath:     keyfilePath,
		ServeIdleLockMinutes: 30,
		StorageProvider:      "local",
	}

	provider, err := local.NewLocalProvider(remoteDir)
	if err != nil {
		t.Fatalf("init local provider: %v", err)
	}
	ctx := context.Background()
	pool := engine.NewPool(2)
	pool.Start(ctx)
	defer pool.Close()

	srv := server.NewSessionServer(cfg, provider, pool, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	client := ts.Client()

	// 1. Run first-run setup in "create" mode: creates vault.key, returns recoveryCode, and unlocks session.
	res, err := client.Post(ts.URL+"/api/session/setup", "application/json", strings.NewReader(`{"mode":"create","passphrase":"brand-new-passphrase"}`))
	if err != nil || res.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on /api/session/setup, got %v (err=%v)", res, err)
	}
	var setupResp struct {
		Locked       bool   `json:"locked"`
		RecoveryCode string `json:"recoveryCode"`
	}
	_ = json.NewDecoder(res.Body).Decode(&setupResp)
	res.Body.Close()

	if setupResp.Locked || setupResp.RecoveryCode == "" {
		t.Fatalf("unexpected setup response: %+v", setupResp)
	}
	if !crypto.KeyfileExists(keyfilePath) {
		t.Fatal("expected vault.key to be created by /api/session/setup")
	}

	// 2. Second setup attempt must be rejected with 409 Conflict.
	res, _ = client.Post(ts.URL+"/api/session/setup", "application/json", strings.NewReader(`{"mode":"create","passphrase":"another-passphrase"}`))
	res.Body.Close()
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on repeat setup, got %d", res.StatusCode)
	}

	// 3. Lock and unlock with the new passphrase.
	res, _ = client.Post(ts.URL+"/api/session/lock", "application/json", strings.NewReader(`{}`))
	res.Body.Close()
	res, _ = client.Post(ts.URL+"/api/session/unlock", "application/json", strings.NewReader(`{"passphrase":"brand-new-passphrase"}`))
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 unlocking with setup passphrase, got %d", res.StatusCode)
	}
}
