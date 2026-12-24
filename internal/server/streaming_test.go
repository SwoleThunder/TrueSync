package server_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/zkvault/vault/internal/config"
	"github.com/zkvault/vault/internal/crypto/v1"
	"github.com/zkvault/vault/internal/engine"
	"github.com/zkvault/vault/internal/providers/local"
	"github.com/zkvault/vault/internal/server"
	truesync "github.com/zkvault/vault/internal/sync"
)

// newStreamingTestHarness spins up an unlocked vault Server with multi-chunk ZKV1 media and read-ahead enabled.
func newStreamingTestHarness(t *testing.T, readahead int) (*httptest.Server, *truesync.Syncer, []byte) {
	t.Helper()

	tmpRoot := t.TempDir()
	cfg := &config.Config{
		AppTitle:              "TrueSync",
		DefaultCipherSuite:    v1.CipherAESGCM,
		MaxWorkers:            2,
		ChunkSizeSmall:        64 * 1024, // 64 KiB chunks so a 350 KiB test file spans 6 chunks
		ChunkSizeLarge:        64 * 1024,
		LargeFileThreshold:    10 * 1024 * 1024,
		StreamReadaheadChunks: readahead,
		VaultStoragePath:      filepath.Join(tmpRoot, "state"),
		VaultTempPath:         filepath.Join(tmpRoot, "temp"),
		VaultManifestKey:      "manifest.zkv",
		StorageProvider:       "local",
	}

	provider, err := local.NewLocalProvider(filepath.Join(tmpRoot, "remote"))
	if err != nil {
		t.Fatalf("init local provider: %v", err)
	}

	ctx := context.Background()
	pool := engine.NewPool(2)
	pool.Start(ctx)
	t.Cleanup(pool.Close)

	vaultKey := make([]byte, 32)
	if _, err := rand.Read(vaultKey); err != nil {
		t.Fatalf("generate vault key: %v", err)
	}

	syncer := truesync.NewSyncer(cfg, provider, vaultKey, pool)

	payload := make([]byte, 350*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("generate payload: %v", err)
	}
	if _, err := syncer.PutBytes(ctx, "media/clip.mp4", payload); err != nil {
		t.Fatalf("upload test media: %v", err)
	}

	srv := server.New(cfg, syncer)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	return ts, syncer, payload
}

// assertRangeEndpoint verifies HEAD, cross-chunk 206, tail 206, If-Range, and 304 Not Modified behavior.
func assertRangeEndpoint(t *testing.T, client *http.Client, targetURL string, payload []byte) {
	t.Helper()

	// 1. HEAD returns full plaintext length, Accept-Ranges, and a strong ETag.
	req, _ := http.NewRequest(http.MethodHead, targetURL, nil)
	res, err := client.Do(req)
	if err != nil {
		t.Fatalf("HEAD %s failed: %v", targetURL, err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("HEAD expected 200, got %d", res.StatusCode)
	}
	if res.ContentLength != int64(len(payload)) {
		t.Fatalf("HEAD Content-Length=%d, want %d", res.ContentLength, len(payload))
	}
	etag := res.Header.Get("ETag")
	if etag == "" {
		t.Fatalf("HEAD %s missing ETag header", targetURL)
	}

	// 2. Cross-chunk Range request (spans chunks 1 and 2) returns exact plaintext bytes.
	start, end := 60000, 140000
	req, _ = http.NewRequest(http.MethodGet, targetURL, nil)
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", start, end))
	res, err = client.Do(req)
	if err != nil {
		t.Fatalf("Range GET failed: %v", err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusPartialContent {
		t.Fatalf("cross-chunk Range expected 206, got %d", res.StatusCode)
	}
	wantRange := fmt.Sprintf("bytes %d-%d/%d", start, end, len(payload))
	if got := res.Header.Get("Content-Range"); got != wantRange {
		t.Fatalf("Content-Range=%q, want %q", got, wantRange)
	}
	if !bytes.Equal(body, payload[start:end+1]) {
		t.Fatalf("cross-chunk Range bytes mismatch (got %d bytes)", len(body))
	}

	// 3. Tail Range request (simulates MP4 moov atom seek near end of file).
	tailStart := len(payload) - 12345
	req, _ = http.NewRequest(http.MethodGet, targetURL, nil)
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-", tailStart))
	res, err = client.Do(req)
	if err != nil {
		t.Fatalf("tail Range GET failed: %v", err)
	}
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusPartialContent {
		t.Fatalf("tail Range expected 206, got %d", res.StatusCode)
	}
	if !bytes.Equal(body, payload[tailStart:]) {
		t.Fatalf("tail Range bytes mismatch")
	}

	// 4. Matching If-Range yields 206; stale If-Range falls back to 200 full content.
	req, _ = http.NewRequest(http.MethodGet, targetURL, nil)
	req.Header.Set("Range", "bytes=0-1023")
	req.Header.Set("If-Range", etag)
	res, err = client.Do(req)
	if err != nil {
		t.Fatalf("If-Range match GET failed: %v", err)
	}
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusPartialContent || !bytes.Equal(body, payload[:1024]) {
		t.Fatalf("If-Range match expected 206 + first 1024 bytes, got %d (%d bytes)", res.StatusCode, len(body))
	}

	req, _ = http.NewRequest(http.MethodGet, targetURL, nil)
	req.Header.Set("Range", "bytes=0-1023")
	req.Header.Set("If-Range", `"stale-etag"`)
	res, err = client.Do(req)
	if err != nil {
		t.Fatalf("If-Range stale GET failed: %v", err)
	}
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !bytes.Equal(body, payload) {
		t.Fatalf("If-Range stale expected 200 + full payload, got %d (%d bytes)", res.StatusCode, len(body))
	}

	// 5. If-None-Match with current ETag returns 304 Not Modified.
	req, _ = http.NewRequest(http.MethodGet, targetURL, nil)
	req.Header.Set("If-None-Match", etag)
	res, err = client.Do(req)
	if err != nil {
		t.Fatalf("If-None-Match GET failed: %v", err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNotModified {
		t.Fatalf("If-None-Match expected 304, got %d", res.StatusCode)
	}
}

func TestWebDAVAndAPIRangeStreaming(t *testing.T) {
	ts, _, payload := newStreamingTestHarness(t, 2)
	client := ts.Client()

	t.Run("WebDAV", func(t *testing.T) {
		assertRangeEndpoint(t, client, ts.URL+"/dav/media/clip.mp4", payload)
	})

	t.Run("APIDownload", func(t *testing.T) {
		assertRangeEndpoint(t, client, ts.URL+"/api/download?path=media/clip.mp4&inline=1", payload)
	})
}

func TestRangeReaderReadaheadRandomAndSequentialSeeks(t *testing.T) {
	_, syncer, payload := newStreamingTestHarness(t, 3)

	rr, _, err := syncer.OpenPathRangeReader(context.Background(), "media/clip.mp4")
	if err != nil {
		t.Fatalf("OpenPathRangeReader failed: %v", err)
	}
	defer rr.Close()

	// Sequential full stream with 3-chunk background read-ahead active.
	gotAll, err := io.ReadAll(rr)
	if err != nil {
		t.Fatalf("sequential ReadAll failed: %v", err)
	}
	if !bytes.Equal(gotAll, payload) {
		t.Fatalf("sequential ReadAll payload mismatch")
	}

	// Rapid random seeks (end -> start -> middle -> near-end) to exercise prefetch eviction under -race.
	seeks := []struct {
		offset int64
		length int
	}{
		{int64(len(payload) - 8192), 8192},
		{0, 16384},
		{131072 - 1024, 4096},
		{262144 + 512, 3000},
		{65536 - 100, 250},
	}
	for _, tc := range seeks {
		if _, err := rr.Seek(tc.offset, io.SeekStart); err != nil {
			t.Fatalf("Seek(%d) failed: %v", tc.offset, err)
		}
		buf := make([]byte, tc.length)
		if _, err := io.ReadFull(rr, buf); err != nil {
			t.Fatalf("ReadFull at %d failed: %v", tc.offset, err)
		}
		want := payload[tc.offset : tc.offset+int64(tc.length)]
		if !bytes.Equal(buf, want) {
			t.Fatalf("random seek mismatch at offset %d len %d", tc.offset, tc.length)
		}
	}
}
