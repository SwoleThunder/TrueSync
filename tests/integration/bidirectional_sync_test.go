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

// TestBidirectionalMultiDeviceSyncAndConflicts simulates two independent devices sharing one vault.
func TestBidirectionalMultiDeviceSyncAndConflicts(t *testing.T) {
	tmpRoot := t.TempDir()
	remoteDir := filepath.Join(tmpRoot, "remote")

	dirA := filepath.Join(tmpRoot, "device-a", "sync")
	stateA := filepath.Join(tmpRoot, "device-a", "state")
	tempA := filepath.Join(tmpRoot, "device-a", "temp")

	dirB := filepath.Join(tmpRoot, "device-b", "sync")
	stateB := filepath.Join(tmpRoot, "device-b", "state")
	tempB := filepath.Join(tmpRoot, "device-b", "temp")

	provider, err := local.NewLocalProvider(remoteDir)
	if err != nil {
		t.Fatalf("failed to init shared provider: %v", err)
	}

	masterKey, err := crypto.GenerateMasterKey()
	if err != nil {
		t.Fatalf("failed to generate master key: %v", err)
	}

	ctx := context.Background()
	pool := engine.NewPool(2)
	pool.Start(ctx)
	defer pool.Close()

	makeCfg := func(statePath, tempPath string) *config.Config {
		return &config.Config{
			DefaultCipherSuite: v1.CipherAESGCM,
			MaxWorkers:         2,
			ChunkSizeSmall:     1024 * 1024,
			ChunkSizeLarge:     4 * 1024 * 1024,
			LargeFileThreshold: 100 * 1024 * 1024,
			VaultStoragePath:   statePath,
			VaultTempPath:      tempPath,
			VaultManifestKey:   "manifest.zkv",
			StorageProvider:    "local",
		}
	}

	syncA := truesync.NewSyncer(makeCfg(stateA, tempA), provider, masterKey, pool)
	syncB := truesync.NewSyncer(makeCfg(stateB, tempB), provider, masterKey, pool)

	// 1. Device A creates two files and syncs.
	if err := os.MkdirAll(dirA, 0700); err != nil {
		t.Fatalf("mkdir dirA: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dirA, "shared.txt"), []byte("v1 initial"), 0600); err != nil {
		t.Fatalf("write shared.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dirA, "remove-me.txt"), []byte("delete test"), 0600); err != nil {
		t.Fatalf("write remove-me.txt: %v", err)
	}

	stats, err := syncA.Sync(ctx, dirA)
	if err != nil {
		t.Fatalf("device A initial sync failed: %v", err)
	}
	if stats.Uploaded != 2 || stats.Downloaded != 0 {
		t.Fatalf("device A expected Uploaded=2 Downloaded=0, got %+v", stats)
	}

	// 2. Device B joins empty and receives both files.
	stats, err = syncB.Sync(ctx, dirB)
	if err != nil {
		t.Fatalf("device B initial sync failed: %v", err)
	}
	if stats.Downloaded != 2 || stats.Uploaded != 0 {
		t.Fatalf("device B expected Downloaded=2 Uploaded=0, got %+v", stats)
	}

	// 3. Device B adds a new file and deletes remove-me.txt, then syncs.
	if err := os.WriteFile(filepath.Join(dirB, "from-b.txt"), []byte("hello from B"), 0600); err != nil {
		t.Fatalf("write from-b.txt: %v", err)
	}
	if err := os.Remove(filepath.Join(dirB, "remove-me.txt")); err != nil {
		t.Fatalf("remove remove-me.txt on B: %v", err)
	}

	stats, err = syncB.Sync(ctx, dirB)
	if err != nil {
		t.Fatalf("device B push/delete sync failed: %v", err)
	}
	if stats.Uploaded != 1 || stats.Deleted != 1 {
		t.Fatalf("device B expected Uploaded=1 Deleted=1, got %+v", stats)
	}

	// 4. Device A syncs: receives from-b.txt and deletes remove-me.txt locally.
	stats, err = syncA.Sync(ctx, dirA)
	if err != nil {
		t.Fatalf("device A converge sync failed: %v", err)
	}
	if stats.Downloaded != 1 || stats.LocalDeleted != 1 {
		t.Fatalf("device A expected Downloaded=1 LocalDeleted=1, got %+v", stats)
	}
	if _, err := os.Stat(filepath.Join(dirA, "remove-me.txt")); !os.IsNotExist(err) {
		t.Fatal("expected remove-me.txt to be deleted locally on device A")
	}

	// 5. Concurrent edit conflict: both devices edit shared.txt independently.
	if err := os.WriteFile(filepath.Join(dirA, "shared.txt"), []byte("version from A"), 0600); err != nil {
		t.Fatalf("edit shared.txt on A: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dirB, "shared.txt"), []byte("version from B"), 0600); err != nil {
		t.Fatalf("edit shared.txt on B: %v", err)
	}

	// Device A syncs first; Device B syncs second and preserves its edit as a conflict copy.
	if _, err := syncA.Sync(ctx, dirA); err != nil {
		t.Fatalf("device A conflict-setup sync failed: %v", err)
	}
	stats, err = syncB.Sync(ctx, dirB)
	if err != nil {
		t.Fatalf("device B conflict sync failed: %v", err)
	}
	if stats.Conflicts != 1 {
		t.Fatalf("expected Conflicts=1 on device B, got %+v", stats)
	}

	mainContent, err := os.ReadFile(filepath.Join(dirB, "shared.txt"))
	if err != nil || !bytes.Equal(mainContent, []byte("version from A")) {
		t.Fatalf("expected remote winner on shared.txt, got %q (err=%v)", string(mainContent), err)
	}

	// Locate preserved conflict copy on Device B.
	entries, err := os.ReadDir(dirB)
	if err != nil {
		t.Fatalf("readdir dirB: %v", err)
	}
	var conflictFile string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "shared.conflict-") && strings.HasSuffix(e.Name(), ".txt") {
			conflictFile = e.Name()
		}
	}
	if conflictFile == "" {
		t.Fatal("expected shared.conflict-*.txt to be created on device B")
	}
	conflictContent, err := os.ReadFile(filepath.Join(dirB, conflictFile))
	if err != nil || !bytes.Equal(conflictContent, []byte("version from B")) {
		t.Fatalf("conflict copy content mismatch: got %q (err=%v)", string(conflictContent), err)
	}

	// Device A syncs again and receives Device B's preserved conflict copy.
	stats, err = syncA.Sync(ctx, dirA)
	if err != nil {
		t.Fatalf("device A post-conflict sync failed: %v", err)
	}
	if stats.Downloaded != 1 {
		t.Fatalf("device A expected to download 1 conflict copy, got %+v", stats)
	}
	conflictOnA, err := os.ReadFile(filepath.Join(dirA, conflictFile))
	if err != nil || !bytes.Equal(conflictOnA, []byte("version from B")) {
		t.Fatalf("conflict copy on device A mismatch: got %q (err=%v)", string(conflictOnA), err)
	}

	// 6. Edit-vs-delete conflict: Device B deletes from-b.txt while Device A edits it.
	if err := os.Remove(filepath.Join(dirB, "from-b.txt")); err != nil {
		t.Fatalf("delete from-b.txt on B: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dirA, "from-b.txt"), []byte("important edit from A"), 0600); err != nil {
		t.Fatalf("edit from-b.txt on A: %v", err)
	}

	if _, err := syncB.Sync(ctx, dirB); err != nil {
		t.Fatalf("device B delete sync failed: %v", err)
	}
	stats, err = syncA.Sync(ctx, dirA)
	if err != nil {
		t.Fatalf("device A edit-vs-delete sync failed: %v", err)
	}
	if stats.Uploaded != 1 {
		t.Fatalf("expected edit to win over delete (Uploaded=1), got %+v", stats)
	}

	// Device B syncs and restores Device A's preserved edit.
	if _, err := syncB.Sync(ctx, dirB); err != nil {
		t.Fatalf("device B restore sync failed: %v", err)
	}
	kept, err := os.ReadFile(filepath.Join(dirB, "from-b.txt"))
	if err != nil || !bytes.Equal(kept, []byte("important edit from A")) {
		t.Fatalf("expected Device A's edit to be restored on Device B, got %q (err=%v)", string(kept), err)
	}
}
