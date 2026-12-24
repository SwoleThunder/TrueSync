package integration

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/zkvault/vault/internal/config"
	"github.com/zkvault/vault/internal/crypto"
	"github.com/zkvault/vault/internal/crypto/v1"
	"github.com/zkvault/vault/internal/engine"
	"github.com/zkvault/vault/internal/providers/local"
	truesync "github.com/zkvault/vault/internal/sync"
)

// TestSyncPushDeltaAndPull verifies push encryption, delta skipping, zero plaintext leakage, and full restore.
func TestSyncPushDeltaAndPull(t *testing.T) {
	tmpRoot := t.TempDir()
	srcDir := filepath.Join(tmpRoot, "src")
	dstDir := filepath.Join(tmpRoot, "dst")
	remoteDir := filepath.Join(tmpRoot, "remote")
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
		VaultStoragePath:   remoteDir,
		VaultTempPath:      tempDir,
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

	// 1. Initial push uploads both files
	stats, err := syncer.Push(ctx, srcDir)
	if err != nil {
		t.Fatalf("initial push failed: %v", err)
	}
	if stats.Uploaded != 2 || stats.Skipped != 0 {
		t.Fatalf("expected Uploaded=2 Skipped=0, got Uploaded=%d Skipped=%d", stats.Uploaded, stats.Skipped)
	}

	// 2. Confirm remote ciphertext contains zero plaintext
	encBytes, err := os.ReadFile(filepath.Join(remoteDir, "notes.txt.zkv"))
	if err != nil {
		t.Fatalf("expected encrypted remote file: %v", err)
	}
	if bytes.Contains(encBytes, []byte("top secret")) {
		t.Fatal("plaintext leaked into remote .zkv object")
	}

	// 3. Second push skips unchanged files via SHA-256 delta tracking
	stats, err = syncer.Push(ctx, srcDir)
	if err != nil {
		t.Fatalf("repeat push failed: %v", err)
	}
	if stats.Uploaded != 0 || stats.Skipped != 2 {
		t.Fatalf("expected Uploaded=0 Skipped=2, got Uploaded=%d Skipped=%d", stats.Uploaded, stats.Skipped)
	}

	// 4. Pull into a fresh directory and confirm byte-for-byte parity
	pullStats, err := syncer.Pull(ctx, dstDir)
	if err != nil {
		t.Fatalf("pull failed: %v", err)
	}
	if pullStats.Downloaded != 2 {
		t.Fatalf("expected Downloaded=2, got %d", pullStats.Downloaded)
	}

	restoredA, err := os.ReadFile(filepath.Join(dstDir, "notes.txt"))
	if err != nil || !bytes.Equal(restoredA, fileA) {
		t.Fatalf("restored notes.txt mismatch: err=%v", err)
	}
	restoredB, err := os.ReadFile(filepath.Join(dstDir, "docs", "spec.txt"))
	if err != nil || !bytes.Equal(restoredB, fileB) {
		t.Fatalf("restored docs/spec.txt mismatch: err=%v", err)
	}
}
