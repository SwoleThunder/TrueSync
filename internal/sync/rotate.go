package sync

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"

	"github.com/zkvault/vault/internal/crypto/v1"
	"github.com/zkvault/vault/internal/engine"
	"github.com/zkvault/vault/internal/providers"
)

// RotationReport summarizes a completed vault master-key rotation.
type RotationReport struct {
	ObjectsRotated    int    `json:"objectsRotated"`
	BytesRotated      int64  `json:"bytesRotated"`
	OldObjectsDeleted int    `json:"oldObjectsDeleted"`
	OldObjectsFailed  int    `json:"oldObjectsFailed"`
	ManifestRevision  uint64 `json:"manifestRevision"`
	EmptyVault        bool   `json:"emptyVault"`
}

// RotateVaultKey stream-re-encrypts all live, versioned, and trashed blobs under newVaultKey,
// commits the updated manifest.zkv atomically via ETag CAS, verifies decryptability, and prunes old blobs.
func (s *Syncer) RotateVaultKey(ctx context.Context, newVaultKey []byte) (RotationReport, error) {
	if len(newVaultKey) != 32 {
		return RotationReport{}, fmt.Errorf("invalid new vault key length: %d", len(newVaultKey))
	}
	if bytes.Equal(s.vaultKey, newVaultKey) {
		return RotationReport{}, fmt.Errorf("new vault key must differ from current vault key")
	}

	if locker, ok := s.provider.(providerLocker); ok {
		release, err := locker.AcquireLock(ctx, "manifest", 5*time.Minute)
		if err != nil {
			return RotationReport{}, fmt.Errorf("failed acquiring manifest lock for rotation: %w", err)
		}
		defer release()
	}

	latest, remoteETag, hasRemote, err := s.loadRemoteManifestWithETag(ctx)
	if err != nil {
		return RotationReport{}, fmt.Errorf("failed loading remote manifest for rotation: %w", err)
	}
	if !hasRemote {
		// Vault has not written manifest.zkv yet; swap active key directly.
		newCopy := append([]byte(nil), newVaultKey...)
		clear(s.vaultKey)
		s.vaultKey = newCopy
		return RotationReport{EmptyVault: true}, nil
	}

	// Deduplicate all referenced ciphertext keys across live files, versions, and trash.
	oldKeys := make([]string, 0, len(latest.Files))
	seen := make(map[string]bool)
	addKey := func(k string) {
		if k != "" && !seen[k] {
			seen[k] = true
			oldKeys = append(oldKeys, k)
		}
	}
	for _, entry := range latest.Files {
		addKey(entry.ObjectKey)
	}
	for _, list := range latest.Versions {
		for _, v := range list {
			addKey(v.ObjectKey)
		}
	}
	for _, t := range latest.Trash {
		addKey(t.Entry.ObjectKey)
	}

	// Dedicated encryption worker pool avoids any channel deadlock across io.Pipe with s.pool.
	encPool := engine.NewPool(s.cfg.MaxWorkers)
	encPool.Start(ctx)
	defer encPool.Close()

	oldToNew := make(map[string]string, len(oldKeys))
	createdKeys := make([]string, 0, len(oldKeys))
	rollback := func() {
		for _, k := range createdKeys {
			if rmErr := s.provider.Delete(context.Background(), k); rmErr != nil {
				slog.Warn("Rollback failed deleting newly staged rotated object", "objectKey", k, "error", rmErr)
			}
		}
	}

	var totalPlainBytes int64
	for _, oldKey := range oldKeys {
		newKey, plainBytes, err := s.reencryptObjectStreaming(ctx, oldKey, newVaultKey, encPool)
		if err != nil {
			rollback()
			return RotationReport{}, fmt.Errorf("failed re-encrypting object %s: %w", oldKey, err)
		}
		oldToNew[oldKey] = newKey
		createdKeys = append(createdKeys, newKey)
		totalPlainBytes += plainBytes
	}

	// Remap all manifest references onto the newly encrypted object keys.
	candidate := latest.Clone()
	for p, entry := range candidate.Files {
		if nk, ok := oldToNew[entry.ObjectKey]; ok {
			entry.ObjectKey = nk
			candidate.Files[p] = entry
		}
	}
	for p, list := range candidate.Versions {
		for i := range list {
			if nk, ok := oldToNew[list[i].ObjectKey]; ok {
				list[i].ObjectKey = nk
			}
		}
		candidate.Versions[p] = list
	}
	for id, tr := range candidate.Trash {
		if nk, ok := oldToNew[tr.Entry.ObjectKey]; ok {
			tr.Entry.ObjectKey = nk
			candidate.Trash[id] = tr
		}
	}

	commitID := generateCommitID()
	candidate.Version = 1
	candidate.Revision = latest.Revision + 1
	candidate.WriterID = commitID
	candidate.UpdatedAt = time.Now().UTC()

	ciphertext, err := EncryptManifest(ctx, newVaultKey, candidate, s.cfg.ChunkSizeSmall, s.cfg.DefaultCipherSuite, encPool)
	if err != nil {
		rollback()
		return RotationReport{}, fmt.Errorf("failed encrypting rotated manifest: %w", err)
	}

	// Atomic compare-and-swap commit so concurrent device writes abort cleanly instead of losing files.
	committed := false
	if casPutter, ok := s.provider.(providers.ConditionalPutter); ok && remoteETag != "" {
		_, err := casPutter.PutIfMatch(ctx, s.manifestKey, bytes.NewReader(ciphertext), int64(len(ciphertext)), remoteETag)
		if err == nil {
			committed = true
		} else if errors.Is(err, providers.ErrPreconditionFailed) {
			rollback()
			return RotationReport{}, fmt.Errorf("vault changed concurrently during key rotation; pause other devices and retry")
		} else if !errors.Is(err, providers.ErrNotSupported) {
			rollback()
			return RotationReport{}, fmt.Errorf("failed committing rotated manifest: %w", err)
		}
	}
	if !committed {
		if err := s.provider.Put(ctx, s.manifestKey, bytes.NewReader(ciphertext), int64(len(ciphertext))); err != nil {
			rollback()
			return RotationReport{}, fmt.Errorf("failed committing rotated manifest: %w", err)
		}
	}

	// Read-back verify the newly committed manifest decrypts cleanly under newVaultKey before deleting old blobs.
	rc, err := s.provider.Get(ctx, s.manifestKey)
	if err != nil {
		return RotationReport{}, fmt.Errorf("rotated manifest committed but verification read failed: %w", err)
	}
	verifyBytes, readErr := io.ReadAll(rc)
	_ = rc.Close()
	if readErr != nil {
		return RotationReport{}, fmt.Errorf("rotated manifest committed but verification read failed: %w", readErr)
	}
	verified, err := DecryptManifest(ctx, newVaultKey, verifyBytes, encPool)
	if err != nil || verified.WriterID != commitID || verified.Revision != candidate.Revision {
		return RotationReport{}, fmt.Errorf("rotated manifest verification failed: %w", err)
	}

	// Switch the syncer's active key only after the new remote manifest is verified.
	newCopy := append([]byte(nil), newVaultKey...)
	clear(s.vaultKey)
	s.vaultKey = newCopy

	// Prune obsolete ciphertext blobs now that manifest.zkv points exclusively to the rotated keys.
	deleted := 0
	failed := 0
	for _, oldKey := range oldKeys {
		if err := s.provider.Delete(ctx, oldKey); err != nil {
			failed++
			slog.Warn("Failed deleting old ciphertext object after rotation (run `vault gc` later)", "objectKey", oldKey, "error", err)
		} else {
			deleted++
		}
	}

	slog.Info("Completed crash-safe vault key rotation",
		"objectsRotated", len(oldKeys),
		"bytesRotated", totalPlainBytes,
		"oldDeleted", deleted,
		"manifestRev", candidate.Revision,
	)

	return RotationReport{
		ObjectsRotated:    len(oldKeys),
		BytesRotated:      totalPlainBytes,
		OldObjectsDeleted: deleted,
		OldObjectsFailed:  failed,
		ManifestRevision:  candidate.Revision,
	}, nil
}

// reencryptObjectStreaming streams plaintext through an in-memory io.Pipe from oldKey into a
// newly encrypted ciphertext staging file under newVaultKey (plaintext never hits disk).
func (s *Syncer) reencryptObjectStreaming(ctx context.Context, oldKey string, newVaultKey []byte, encPool *engine.Pool) (string, int64, error) {
	rc, err := s.provider.Get(ctx, oldKey)
	if err != nil {
		return "", 0, err
	}
	defer rc.Close()

	// Inspect the 112-byte ZKV1 header first to obtain exact OriginalSize without spooling plaintext.
	hdrBytes := make([]byte, v1.HeaderSize)
	if _, err := io.ReadFull(rc, hdrBytes); err != nil {
		return "", 0, fmt.Errorf("failed reading ZKV1 header: %w", err)
	}
	hdr, err := v1.DecodeHeader(hdrBytes)
	if err != nil {
		return "", 0, fmt.Errorf("invalid ZKV1 header: %w", err)
	}

	fullCipherReader := io.MultiReader(bytes.NewReader(hdrBytes), rc)

	encFile, err := s.createTempFile("zkv-rot-*.tmp")
	if err != nil {
		return "", 0, fmt.Errorf("failed creating rotation staging file: %w", err)
	}
	encPath := encFile.Name()
	defer func() {
		_ = encFile.Close()
		_ = os.Remove(encPath)
	}()

	chunkSize := s.cfg.ChunkSizeSmall
	if hdr.OriginalSize > s.cfg.LargeFileThreshold {
		chunkSize = s.cfg.ChunkSizeLarge
	}

	pr, pw := io.Pipe()
	decErrCh := make(chan error, 1)
	go func() {
		decErr := v1.DecryptFile(ctx, s.vaultKey, fullCipherReader, pw, s.pool)
		_ = pw.CloseWithError(decErr)
		decErrCh <- decErr
	}()

	encErr := v1.EncryptFile(ctx, newVaultKey, pr, encFile, int64(hdr.OriginalSize), chunkSize, s.cfg.DefaultCipherSuite, encPool)
	_ = pr.Close()
	decErr := <-decErrCh

	if decErr != nil {
		return "", 0, fmt.Errorf("decrypt with old key failed: %w", decErr)
	}
	if encErr != nil {
		return "", 0, fmt.Errorf("encrypt with new key failed: %w", encErr)
	}

	encStat, err := encFile.Stat()
	if err != nil {
		return "", 0, err
	}
	if _, err := encFile.Seek(0, io.SeekStart); err != nil {
		return "", 0, err
	}

	newKey, err := GenerateObjectKey()
	if err != nil {
		return "", 0, err
	}
	if err := s.provider.Put(ctx, newKey, encFile, encStat.Size()); err != nil {
		return "", 0, fmt.Errorf("failed uploading rotated object: %w", err)
	}

	return newKey, int64(hdr.OriginalSize), nil
}
