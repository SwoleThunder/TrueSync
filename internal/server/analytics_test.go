package server_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zkvault/vault/internal/config"
	"github.com/zkvault/vault/internal/crypto/v1"
	"github.com/zkvault/vault/internal/engine"
	"github.com/zkvault/vault/internal/providers/local"
	"github.com/zkvault/vault/internal/server"
)

func TestAnalyticsAndProvidersAPI(t *testing.T) {
	tmpRoot := t.TempDir()
	cfg := &config.Config{
		AppTitle:              "TrueSync",
		DefaultCipherSuite:    v1.CipherAESGCM,
		MaxWorkers:            2,
		ChunkSizeSmall:        64 * 1024,
		ChunkSizeLarge:        64 * 1024,
		LargeFileThreshold:    10 * 1024 * 1024,
		StreamReadaheadChunks: 2,
		VaultStoragePath:      filepath.Join(tmpRoot, "state"),
		VaultTempPath:         filepath.Join(tmpRoot, "temp"),
		VaultManifestKey:      "manifest.zkv",
		StorageProvider:       "local",
	}

	prov, err := local.NewLocalProvider(filepath.Join(tmpRoot, "remote"))
	if err != nil {
		t.Fatalf("NewLocalProvider: %v", err)
	}
	pool := engine.NewPool(2)
	pool.Start(context.Background())
	t.Cleanup(pool.Close)

	vaultKey := make([]byte, 32)
	_, _ = rand.Read(vaultKey)

	srv := server.NewSessionServer(cfg, prov, pool, vaultKey)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	client := ts.Client()

	// Upload a 128 KiB file and stream it back over both HTTP and WebDAV.
	payload := make([]byte, 128*1024)
	_, _ = rand.Read(payload)

	putReq, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/upload?path=video/test.mp4", bytes.NewReader(payload))
	putRes, err := client.Do(putReq)
	if err != nil || putRes.StatusCode != http.StatusCreated {
		t.Fatalf("upload failed: err=%v status=%v", err, putRes)
	}
	putRes.Body.Close()

	// Stream via /api/download?inline=1.
	dlRes, err := client.Get(ts.URL + "/api/download?path=video/test.mp4&inline=1")
	if err != nil || dlRes.StatusCode != http.StatusOK {
		t.Fatalf("download failed: err=%v status=%v", err, dlRes)
	}
	_, _ = io.Copy(io.Discard, dlRes.Body)
	dlRes.Body.Close()

	// Stream a partial range via WebDAV (/dav/).
	davReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/dav/video/test.mp4", nil)
	davReq.Header.Set("Range", "bytes=0-16383")
	davRes, err := client.Do(davReq)
	if err != nil || davRes.StatusCode != http.StatusPartialContent {
		t.Fatalf("WebDAV range failed: err=%v status=%v", err, davRes)
	}
	_, _ = io.Copy(io.Discard, davRes.Body)
	davRes.Body.Close()

	// Check /api/analytics counters and 60s history.
	anRes, err := client.Get(ts.URL + "/api/analytics")
	if err != nil || anRes.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/analytics failed: err=%v status=%v", err, anRes)
	}
	var snap server.AnalyticsSnapshot
	if err := json.NewDecoder(anRes.Body).Decode(&snap); err != nil {
		t.Fatalf("decode analytics: %v", err)
	}
	anRes.Body.Close()

	if snap.TotalBytesEncrypted < int64(len(payload)) {
		t.Fatalf("expected encrypted bytes >= %d, got %d", len(payload), snap.TotalBytesEncrypted)
	}
	if snap.TotalBytesDecrypted < int64(len(payload)+16384) {
		t.Fatalf("expected decrypted bytes >= %d, got %d", len(payload)+16384, snap.TotalBytesDecrypted)
	}
	if snap.ActiveStreamCount != 0 {
		t.Fatalf("expected 0 active streams after transfers closed, got %d", snap.ActiveStreamCount)
	}
	if len(snap.History) != 60 || snap.Engine.ReadaheadChunks != 2 {
		t.Fatalf("unexpected analytics history/engine: len=%d engine=%+v", len(snap.History), snap.Engine)
	}

	// Check /api/providers and /api/providers/test.
	pRes, err := client.Get(ts.URL + "/api/providers")
	if err != nil || pRes.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/providers failed: err=%v status=%v", err, pRes)
	}
	var pInfo struct {
		Active struct {
			Provider    string `json:"provider"`
			SupportsCAS bool   `json:"supportsCAS"`
		} `json:"active"`
		Presets []any `json:"presets"`
	}
	_ = json.NewDecoder(pRes.Body).Decode(&pInfo)
	pRes.Body.Close()
	if pInfo.Active.Provider != "local" || !pInfo.Active.SupportsCAS || len(pInfo.Presets) < 4 {
		t.Fatalf("unexpected /api/providers response: %+v", pInfo)
	}

	testRes, err := client.Post(ts.URL+"/api/providers/test", "application/json", strings.NewReader(`{"useCurrent":true}`))
	if err != nil || testRes.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/providers/test failed: err=%v status=%v", err, testRes)
	}
	var testBody map[string]any
	_ = json.NewDecoder(testRes.Body).Decode(&testBody)
	testRes.Body.Close()
	if testBody["ok"] != true || testBody["manifestExists"] != true {
		t.Fatalf("unexpected /api/providers/test result: %+v", testBody)
	}
}
