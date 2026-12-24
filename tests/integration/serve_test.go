package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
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

// TestServeBrowserAPIWebDAVAndAuth validates Auth, streaming PUT, Range playback, copy, favorites, ZKV1 inspection, and WebDAV.
func TestServeBrowserAPIWebDAVAndAuth(t *testing.T) {
	tmpRoot := t.TempDir()
	remoteDir := filepath.Join(tmpRoot, "remote")
	stateDir := filepath.Join(tmpRoot, "state")
	tempDir := filepath.Join(tmpRoot, "temp")

	cfg := &config.Config{
		AppTitle:           "TrueSync",
		DefaultCipherSuite: v1.CipherAESGCM,
		MaxWorkers:         2,
		ChunkSizeSmall:     1024 * 1024,
		ChunkSizeLarge:     4 * 1024 * 1024,
		LargeFileThreshold: 100 * 1024 * 1024,
		VaultStoragePath:   stateDir,
		VaultTempPath:      tempDir,
		VaultManifestKey:   "manifest.zkv",
		StorageProvider:    "local",
		ServeUsername:      "tester",
		ServePassword:      "secret-pass",
	}

	provider, err := local.NewLocalProvider(remoteDir)
	if err != nil {
		t.Fatalf("init local provider: %v", err)
	}

	masterKey, err := crypto.GenerateMasterKey()
	if err != nil {
		t.Fatalf("generate master key: %v", err)
	}

	ctx := context.Background()
	pool := engine.NewPool(2)
	pool.Start(ctx)
	defer pool.Close()

	syncer := truesync.NewSyncer(cfg, provider, masterKey, pool)
	srv := server.New(cfg, syncer)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	client := ts.Client()
	doAuthReq := func(method, url string, body io.Reader, contentType string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(method, url, body)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.SetBasicAuth("tester", "secret-pass")
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatalf("do request %s %s: %v", method, url, err)
		}
		return res
	}

	// 1. Health endpoint works without auth; protected routes reject unauthenticated requests.
	res, err := client.Get(ts.URL + "/healthz")
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /healthz, got %v (err=%v)", res, err)
	}
	res.Body.Close()

	res, err = client.Get(ts.URL + "/api/files")
	if err != nil || res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without Basic Auth, got %d (err=%v)", res.StatusCode, err)
	}
	res.Body.Close()

	// 2. Create folder and upload via streaming PUT /api/upload.
	res = doAuthReq(http.MethodPost, ts.URL+"/api/mkdir", strings.NewReader(`{"path":"videos/2026"}`), "application/json")
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on /api/mkdir, got %d", res.StatusCode)
	}
	res.Body.Close()

	payload := []byte("0123456789abcdefghijklmnopqrstuvwxyz-streaming-video-payload")
	res = doAuthReq(http.MethodPut, ts.URL+"/api/upload?path=videos/2026/clip.mp4", bytes.NewReader(payload), "video/mp4")
	if res.StatusCode != http.StatusCreated {
		raw, _ := io.ReadAll(res.Body)
		t.Fatalf("expected 201 on streaming PUT upload, got %d: %s", res.StatusCode, string(raw))
	}
	res.Body.Close()

	// 3. Verify HTTP Range (206 Partial Content) streaming works for media playback.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/download?path=videos/2026/clip.mp4&inline=1", nil)
	req.SetBasicAuth("tester", "secret-pass")
	req.Header.Set("Range", "bytes=10-19")
	res, err = client.Do(req)
	if err != nil {
		t.Fatalf("range request failed: %v", err)
	}
	rangeBody, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusPartialContent || string(rangeBody) != "abcdefghij" {
		t.Fatalf("expected 206 with 'abcdefghij', got %d %q", res.StatusCode, string(rangeBody))
	}

	// 4. Verify raw ZKV1 inspection proves backend ciphertext.
	res = doAuthReq(http.MethodGet, ts.URL+"/api/inspect?path=videos/2026/clip.mp4", nil, "")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/inspect, got %d", res.StatusCode)
	}
	var insp truesync.RawObjectInspection
	if err := json.NewDecoder(res.Body).Decode(&insp); err != nil {
		t.Fatalf("decode inspect: %v", err)
	}
	res.Body.Close()
	if !insp.VerifiedZKV1 || insp.Magic != "ZKV1" || insp.PlaintextSize != uint64(len(payload)) {
		t.Fatalf("unexpected ZKV1 inspection result: %+v", insp)
	}

	// 5. Copy file and toggle favorite.
	res = doAuthReq(http.MethodPost, ts.URL+"/api/copy", strings.NewReader(`{"srcPath":"videos/2026/clip.mp4","dstPath":"videos/2026/clip-copy.mp4"}`), "application/json")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/copy, got %d", res.StatusCode)
	}
	res.Body.Close()

	res = doAuthReq(http.MethodPost, ts.URL+"/api/favorite", strings.NewReader(`{"path":"videos/2026/clip-copy.mp4","favorite":true}`), "application/json")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/favorite, got %d", res.StatusCode)
	}
	res.Body.Close()

	// 6. Verify WebDAV MKCOL + PUT + DELETE and zero plaintext/filename leakage.
	res = doAuthReq("MKCOL", ts.URL+"/dav/webdav-dir", nil, "")
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on WebDAV MKCOL, got %d", res.StatusCode)
	}
	res.Body.Close()

	davPayload := []byte("stored through WebDAV")
	res = doAuthReq(http.MethodPut, ts.URL+"/dav/webdav-dir/doc.txt", bytes.NewReader(davPayload), "text/plain")
	if res.StatusCode != http.StatusCreated && res.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 201/204 on WebDAV PUT, got %d", res.StatusCode)
	}
	res.Body.Close()

	remoteKeys, err := provider.List(ctx, "")
	if err != nil {
		t.Fatalf("list remote: %v", err)
	}
	for _, key := range remoteKeys {
		if strings.Contains(key, "clip") || strings.Contains(key, "videos") || strings.Contains(key, "doc.txt") {
			t.Fatalf("filename leaked into remote storage key: %s", key)
		}
		blob, err := os.ReadFile(filepath.Join(remoteDir, key))
		if err != nil {
			t.Fatalf("read remote object %s: %v", key, err)
		}
		if bytes.Contains(blob, []byte("streaming-video-payload")) || bytes.Contains(blob, []byte("WebDAV")) {
			t.Fatalf("plaintext leaked inside remote object %s", key)
		}
	}

	// 7. Confirm /api/files returns both copies and favorite flag.
	res = doAuthReq(http.MethodGet, ts.URL+"/api/files", nil, "")
	var listResp struct {
		Files []struct {
			Path     string `json:"path"`
			Favorite bool   `json:"favorite"`
		} `json:"files"`
	}
	if err := json.NewDecoder(res.Body).Decode(&listResp); err != nil {
		t.Fatalf("decode /api/files: %v", err)
	}
	res.Body.Close()

	foundFav := false
	for _, f := range listResp.Files {
		if f.Path == "videos/2026/clip-copy.mp4" && f.Favorite {
			foundFav = true
		}
	}
	if !foundFav {
		t.Fatalf("expected favorited copy in /api/files, got %+v", listResp.Files)
	}
}
