package integration

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zkvault/vault/internal/config"
	"github.com/zkvault/vault/internal/crypto"
	"github.com/zkvault/vault/internal/crypto/v1"
	"github.com/zkvault/vault/internal/engine"
	"github.com/zkvault/vault/internal/providers/local"
	truesync "github.com/zkvault/vault/internal/sync"
)

// TestSyncZeroKnowledgeMetadataAndDeletes verifies opaque remote keys, encrypted manifests, delta skip, delete propagation, and pull restore.
func TestSyncZeroKnowledgeMetadataAndDeletes(t *testing.T) {
	tmpRoot := t.TempDir()
	srcDir := filepath.Join(tmpRoot, "src")
	dstDir := filepath.Join(tmpRoot, "dst")
	remoteDir := filepath.Join(tmpRoot, "remote")
	stateDir := filepath.Join(tmpRoot, "state")
	tempDir := filepath.Join(tmpRoot, "temp")

	if err := os.MkdirAll(filepath.Join(srcDir, "docs"), 0700); err != nil {
		t.Fatalf("failed to create source dirs: %v", err)
	}

	fileA := []byte("top secret top-level note")
	fileB := []byte("nested confidential project specification")
	if err := os.WriteFile(filepath.Join(srcDir, "notes.txt"), fileA, 0600); err != nil {
		t.Fatalf("failed to write fileA: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "docs", "spec.txt"), fileB, 0600); err != nil {
		t.Fatalf("failed to write fileB: %v", err)
	}

	cfg := &config.Config{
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
		t.Fatalf("failed to init local provider: %v", err)
	}

	masterKey, err := crypto.GenerateMasterKey()
	if err != nil {
		t.Fatalf("failed to generate master key: %v", err)
	}

	ctx := context.Background()
	pool := engine.NewPool(2)
	pool.Start(ctx)
	defer pool.Close()

	syncer := truesync.NewSyncer(cfg, provider, masterKey, pool)

	// 1. Initial push uploads both files under opaque object keys plus encrypted manifest.zkv.
	stats, err := syncer.Push(ctx, srcDir)
	if err != nil {
		t.Fatalf("initial push failed: %v", err)
	}
	if stats.Uploaded != 2 || stats.Deleted != 0 || stats.Skipped != 0 {
		t.Fatalf("expected Uploaded=2 Deleted=0 Skipped=0, got %+v", stats)
	}

	// 2. Verify zero filename and plaintext leakage on the storage backend.
	remoteKeys, err := provider.List(ctx, "")
	if err != nil {
		t.Fatalf("failed to list remote keys: %v", err)
	}
	if len(remoteKeys) != 3 {
		t.Fatalf("expected 3 remote objects (manifest.zkv + 2 opaque blobs), got %v", remoteKeys)
	}
	for _, key := range remoteKeys {
		if strings.Contains(key, "notes") || strings.Contains(key, "spec") || strings.Contains(key, "docs") {
			t.Fatalf("filename metadata leaked into remote key: %s", key)
		}
		blob, err := os.ReadFile(filepath.Join(remoteDir, key))
		if err != nil {
			t.Fatalf("failed reading remote object %s: %v", key, err)
		}
		if bytes.Contains(blob, []byte("top secret")) || bytes.Contains(blob, []byte("notes.txt")) {
			t.Fatalf("plaintext or filename leaked inside encrypted blob %s", key)
		}
	}

	// 3. Repeat push skips unchanged files.
	stats, err = syncer.Push(ctx, srcDir)
	if err != nil {
		t.Fatalf("repeat push failed: %v", err)
	}
	if stats.Uploaded != 0 || stats.Deleted != 0 || stats.Skipped != 2 {
		t.Fatalf("expected Uploaded=0 Deleted=0 Skipped=2, got %+v", stats)
	}

	// 4. Delete one local file and push; verify remote blob is pruned and manifest updated.
	if err := os.Remove(filepath.Join(srcDir, "notes.txt")); err != nil {
		t.Fatalf("failed to remove local notes.txt: %v", err)
	}
	stats, err = syncer.Push(ctx, srcDir)
	if err != nil {
		t.Fatalf("delete push failed: %v", err)
	}
	if stats.Uploaded != 0 || stats.Deleted != 1 || stats.Skipped != 1 {
		t.Fatalf("expected Uploaded=0 Deleted=1 Skipped=1, got %+v", stats)
	}

	remoteKeys, err = provider.List(ctx, "")
	if err != nil {
		t.Fatalf("failed to list remote keys after delete: %v", err)
	}
	if len(remoteKeys) != 2 {
		t.Fatalf("expected 2 remote objects after delete (manifest.zkv + 1 blob), got %v", remoteKeys)
	}

	// 5. Pull into a fresh directory and verify only the surviving file is restored byte-for-byte.
	pullStats, err := syncer.Pull(ctx, dstDir)
	if err != nil {
		t.Fatalf("pull failed: %v", err)
	}
	if pullStats.Downloaded != 1 || pullStats.Skipped != 0 {
		t.Fatalf("expected Downloaded=1 Skipped=0, got %+v", pullStats)
	}
	if _, err := os.Stat(filepath.Join(dstDir, "notes.txt")); !os.IsNotExist(err) {
		t.Fatal("deleted file notes.txt should not be restored on pull")
	}
	restoredB, err := os.ReadFile(filepath.Join(dstDir, "docs", "spec.txt"))
	if err != nil || !bytes.Equal(restoredB, fileB) {
		t.Fatalf("restored docs/spec.txt mismatch: err=%v", err)
	}

	// 6. Repeat pull skips already-matching local files.
	pullStats, err = syncer.Pull(ctx, dstDir)
	if err != nil {
		t.Fatalf("repeat pull failed: %v", err)
	}
	if pullStats.Downloaded != 0 || pullStats.Skipped != 1 {
		t.Fatalf("expected Downloaded=0 Skipped=1 on repeat pull, got %+v", pullStats)
	}
}
