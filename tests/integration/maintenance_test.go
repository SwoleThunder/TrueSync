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

func TestTrashVersioningDoctorAndGC(t *testing.T) {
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

	doReq := func(method, path string, body string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatalf("new req: %v", err)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatalf("do %s %s: %v", method, path, err)
		}
		return res
	}

	// 1. Upload v1 and v2 of report.txt -> v1 must be archived in version history.
	res := doReq(http.MethodPut, "/api/upload?path=docs/report.txt", "version-one-content")
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("upload v1 status=%d", res.StatusCode)
	}
	res.Body.Close()

	res = doReq(http.MethodPut, "/api/upload?path=docs/report.txt", "version-two-content")
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("upload v2 status=%d", res.StatusCode)
	}
	res.Body.Close()

	res = doReq(http.MethodGet, "/api/versions?path=docs/report.txt", "")
	var verResp struct {
		Versions []truesync.VersionEntry `json:"versions"`
	}
	_ = json.NewDecoder(res.Body).Decode(&verResp)
	res.Body.Close()
	if len(verResp.Versions) != 1 {
		t.Fatalf("expected 1 archived version, got %d", len(verResp.Versions))
	}

	// 2. Restore v1 via API and verify live content rolls back to v1.
	restoreBody := `{"path":"docs/report.txt","objectKey":"` + verResp.Versions[0].ObjectKey + `"}`
	res = doReq(http.MethodPost, "/api/versions/restore", restoreBody)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("version restore status=%d", res.StatusCode)
	}
	res.Body.Close()

	res = doReq(http.MethodGet, "/api/download?path=docs/report.txt", "")
	got, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if string(got) != "version-one-content" {
		t.Fatalf("expected version-one-content after restore, got %q", string(got))
	}

	// 3. Soft-delete report.txt -> appears in Trash, then restore it back.
	res = doReq(http.MethodDelete, "/api/file?path=docs/report.txt", "")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("soft-delete status=%d", res.StatusCode)
	}
	res.Body.Close()

	res = doReq(http.MethodGet, "/api/trash", "")
	var trashResp struct {
		Items []truesync.TrashEntry `json:"items"`
	}
	_ = json.NewDecoder(res.Body).Decode(&trashResp)
	res.Body.Close()
	if len(trashResp.Items) != 1 || trashResp.Items[0].OriginalPath != "docs/report.txt" {
		t.Fatalf("unexpected trash items: %+v", trashResp.Items)
	}

	res = doReq(http.MethodPost, "/api/trash/restore", `{"id":"`+trashResp.Items[0].ID+`"}`)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("trash restore status=%d", res.StatusCode)
	}
	res.Body.Close()

	// 4. Plant an unreferenced orphan object and verify Doctor + GC dry-run + GC apply.
	orphanPath := filepath.Join(remoteDir, "orphan-legacy.zkv")
	if err := os.WriteFile(orphanPath, bytes.Repeat([]byte("X"), 64), 0600); err != nil {
		t.Fatalf("write orphan: %v", err)
	}

	res = doReq(http.MethodGet, "/api/doctor", "")
	var docRep truesync.DoctorReport
	_ = json.NewDecoder(res.Body).Decode(&docRep)
	res.Body.Close()
	if len(docRep.OrphanObjects) != 1 || docRep.OrphanObjects[0] != "orphan-legacy.zkv" || len(docRep.CorruptObjects) != 0 {
		t.Fatalf("unexpected doctor report: %+v", docRep)
	}

	res = doReq(http.MethodPost, "/api/gc", `{"apply":false}`)
	var gcDry truesync.GCResult
	_ = json.NewDecoder(res.Body).Decode(&gcDry)
	res.Body.Close()
	if gcDry.OrphanCount != 1 || !gcDry.DryRun {
		t.Fatalf("unexpected dry-run gc: %+v", gcDry)
	}
	if _, err := os.Stat(orphanPath); err != nil {
		t.Fatal("dry-run gc should not delete orphan")
	}

	res = doReq(http.MethodPost, "/api/gc", `{"apply":true}`)
	var gcApplied truesync.GCResult
	_ = json.NewDecoder(res.Body).Decode(&gcApplied)
	res.Body.Close()
	if gcApplied.OrphanCount != 1 || gcApplied.DryRun {
		t.Fatalf("unexpected applied gc: %+v", gcApplied)
	}
	if _, err := os.Stat(orphanPath); !os.IsNotExist(err) {
		t.Fatal("applied gc should have deleted orphan-legacy.zkv")
	}
}
