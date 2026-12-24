package integration

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"github.com/zkvault/vault/internal/config"
	"github.com/zkvault/vault/internal/crypto"
	"github.com/zkvault/vault/internal/crypto/v1"
	"github.com/zkvault/vault/internal/engine"
	"github.com/zkvault/vault/internal/providers/local"
	truesync "github.com/zkvault/vault/internal/sync"
)

// TestConcurrentMultiWriterSafety hammers one shared vault from 4 independent writers concurrently.
func TestConcurrentMultiWriterSafety(t *testing.T) {
	tmpRoot := t.TempDir()
	remoteDir := filepath.Join(tmpRoot, "remote")

	provider, err := local.NewLocalProvider(remoteDir)
	if err != nil {
		t.Fatalf("init local provider: %v", err)
	}
	masterKey, err := crypto.GenerateMasterKey()
	if err != nil {
		t.Fatalf("generate master key: %v", err)
	}

	ctx := context.Background()
	newWriter := func(idx int) (*truesync.Syncer, func()) {
		cfg := &config.Config{
			DefaultCipherSuite: v1.CipherAESGCM,
			MaxWorkers:         2,
			ChunkSizeSmall:     1024 * 1024,
			ChunkSizeLarge:     4 * 1024 * 1024,
			LargeFileThreshold: 100 * 1024 * 1024,
			VaultStoragePath:   filepath.Join(tmpRoot, fmt.Sprintf("state-%d", idx)),
			VaultTempPath:      filepath.Join(tmpRoot, fmt.Sprintf("temp-%d", idx)),
			VaultManifestKey:   "manifest.zkv",
			StorageProvider:    "local",
		}
		pool := engine.NewPool(2)
		pool.Start(ctx)
		return truesync.NewSyncer(cfg, provider, masterKey, pool), pool.Close
	}

	// 1. Seed initial manifest at rev 1.
	seedSyncer, closeSeed := newWriter(0)
	defer closeSeed()
	if _, err := seedSyncer.PutBytes(ctx, "shared.txt", []byte("initial-seed")); err != nil {
		t.Fatalf("seed PutBytes failed: %v", err)
	}

	// 2. Launch 4 independent writers uploading disjoint files + updating shared.txt simultaneously.
	const (
		numWriters     = 4
		filesPerWriter = 4
	)
	var wg sync.WaitGroup
	errCh := make(chan error, numWriters*(filesPerWriter+2))

	for w := 1; w <= numWriters; w++ {
		wg.Add(1)
		go func(writerNum int) {
			defer wg.Done()
			syncer, cleanup := newWriter(writerNum)
			defer cleanup()

			for f := 1; f <= filesPerWriter; f++ {
				p := fmt.Sprintf("writer-%d/file-%d.txt", writerNum, f)
				body := []byte(fmt.Sprintf("payload from writer %d file %d", writerNum, f))
				if _, err := syncer.PutBytes(ctx, p, body); err != nil {
					errCh <- fmt.Errorf("writer %d put %s: %w", writerNum, p, err)
					return
				}
			}

			// All writers also concurrently update shared.txt (every edit must survive live or in Versions).
			if _, err := syncer.PutBytes(ctx, "shared.txt", []byte(fmt.Sprintf("shared-edit-by-%d", writerNum))); err != nil {
				errCh <- fmt.Errorf("writer %d shared update: %w", writerNum, err)
				return
			}
		}(w)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent writer error: %v", err)
	}

	// 3. Verify zero lost files, preserved shared.txt revisions, monotonic Revision, and clean Doctor audit.
	st, err := seedSyncer.Status(ctx)
	if err != nil {
		t.Fatalf("Status failed: %v", err)
	}
	expectedFiles := 1 + numWriters*filesPerWriter // shared.txt + 16 disjoint files
	if st.ActiveFiles != expectedFiles {
		t.Fatalf("expected %d active files (zero lost writes), got %d", expectedFiles, st.ActiveFiles)
	}
	if st.Revision < uint64(expectedFiles) {
		t.Fatalf("expected monotonic Revision >= %d, got %d", expectedFiles, st.Revision)
	}
	if st.WriterID == "" {
		t.Fatal("expected non-empty WriterID on committed manifest")
	}

	// shared.txt had 1 seed + 4 concurrent edits = 1 live + 4 archived versions.
	versions, err := seedSyncer.ListVersions(ctx, "shared.txt")
	if err != nil {
		t.Fatalf("ListVersions(shared.txt) failed: %v", err)
	}
	if len(versions) != numWriters {
		t.Fatalf("expected %d archived versions of shared.txt (zero lost edits), got %d", numWriters, len(versions))
	}

	doc, err := seedSyncer.Doctor(ctx)
	if err != nil {
		t.Fatalf("Doctor failed: %v", err)
	}
	if len(doc.MissingObjects) != 0 || len(doc.CorruptObjects) != 0 || len(doc.OrphanObjects) != 0 {
		t.Fatalf("expected clean Doctor audit after concurrent writes, got missing=%v corrupt=%v orphans=%v",
			doc.MissingObjects, doc.CorruptObjects, doc.OrphanObjects)
	}
}
