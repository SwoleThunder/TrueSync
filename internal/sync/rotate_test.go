package sync_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"path/filepath"
	"testing"

	"github.com/zkvault/vault/internal/providers/local"
)

func TestRotateVaultKeyLiveVersionsTrashAndOldKeyRejected(t *testing.T) {
	tmpRoot := t.TempDir()
	prov, err := local.NewLocalProvider(filepath.Join(tmpRoot, "remote"))
	if err != nil {
		t.Fatalf("init local provider: %v", err)
	}

	oldKey := make([]byte, 32)
	newKey := make([]byte, 32)
	_, _ = rand.Read(oldKey)
	_, _ = rand.Read(newKey)

	ctx := context.Background()
	syncer := newTestSyncer(t, tmpRoot, prov, append([]byte(nil), oldKey...))

	// Populate live file, archived version (via overwrite), and trashed file.
	v1Data := []byte("document-version-1-secret")
	v2Data := []byte("document-version-2-updated-secret")
	trashData := []byte("soft-deleted-photo-bytes")

	if _, err := syncer.PutBytes(ctx, "docs/report.txt", v1Data); err != nil {
		t.Fatalf("put v1: %v", err)
	}
	if _, err := syncer.PutBytes(ctx, "docs/report.txt", v2Data); err != nil {
		t.Fatalf("put v2: %v", err)
	}
	if _, err := syncer.PutBytes(ctx, "photos/old.jpg", trashData); err != nil {
		t.Fatalf("put trash candidate: %v", err)
	}
	if _, err := syncer.DeletePath(ctx, "photos/old.jpg"); err != nil {
		t.Fatalf("soft-delete: %v", err)
	}

	beforeManifest, err := syncer.ManifestSnapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot before rotation: %v", err)
	}
	oldLiveObj := beforeManifest.Files["docs/report.txt"].ObjectKey

	rep, err := syncer.RotateVaultKey(ctx, newKey)
	if err != nil {
		t.Fatalf("RotateVaultKey failed: %v", err)
	}
	if rep.ObjectsRotated != 3 || rep.OldObjectsDeleted != 3 || rep.OldObjectsFailed != 0 {
		t.Fatalf("unexpected rotation report: %+v", rep)
	}

	// Old key must no longer be able to decrypt the vault.
	oldVerifier := newTestSyncer(t, filepath.Join(tmpRoot, "old-check"), prov, append([]byte(nil), oldKey...))
	if _, err := oldVerifier.ManifestSnapshot(ctx); err == nil {
		t.Fatalf("expected old key to fail decrypting rotated manifest")
	}

	// New key decrypts live file, archived version (via restore), and trash item (via restore).
	newVerifier := newTestSyncer(t, filepath.Join(tmpRoot, "new-check"), prov, append([]byte(nil), newKey...))

	afterManifest, err := newVerifier.ManifestSnapshot(ctx)
	if err != nil {
		t.Fatalf("new key ManifestSnapshot failed: %v", err)
	}
	if afterManifest.Files["docs/report.txt"].ObjectKey == oldLiveObj {
		t.Fatalf("expected live file ObjectKey to rotate to a new opaque key")
	}

	gotLive, _, err := newVerifier.GetBytes(ctx, "docs/report.txt")
	if err != nil || !bytes.Equal(gotLive, v2Data) {
		t.Fatalf("rotated live file mismatch: err=%v", err)
	}

	versions, err := newVerifier.ListVersions(ctx, "docs/report.txt")
	if err != nil || len(versions) != 1 {
		t.Fatalf("expected 1 archived version after rotation, got %d (err=%v)", len(versions), err)
	}
	if err := newVerifier.RestoreVersion(ctx, "docs/report.txt", versions[0].ObjectKey); err != nil {
		t.Fatalf("RestoreVersion after rotation failed: %v", err)
	}
	gotV1, _, err := newVerifier.GetBytes(ctx, "docs/report.txt")
	if err != nil || !bytes.Equal(gotV1, v1Data) {
		t.Fatalf("restored v1 content mismatch after rotation: err=%v", err)
	}

	trashItems, err := newVerifier.ListTrash(ctx)
	if err != nil || len(trashItems) != 1 {
		t.Fatalf("expected 1 trash item after rotation, got %d (err=%v)", len(trashItems), err)
	}
	if _, err := newVerifier.RestoreTrash(ctx, trashItems[0].ID); err != nil {
		t.Fatalf("RestoreTrash after rotation failed: %v", err)
	}
	gotTrash, _, err := newVerifier.GetBytes(ctx, "photos/old.jpg")
	if err != nil || !bytes.Equal(gotTrash, trashData) {
		t.Fatalf("restored trash content mismatch after rotation: err=%v", err)
	}

	// Verify old ciphertext blob was pruned from remote storage.
	if _, err := prov.Stat(ctx, oldLiveObj); err == nil {
		t.Fatalf("expected old object %s to be deleted after rotation", oldLiveObj)
	}
}
