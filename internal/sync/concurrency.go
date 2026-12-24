package sync

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"
)

type providerLocker interface {
	AcquireLock(ctx context.Context, name string, ttl time.Duration) (func() error, error)
}

const maxManifestCommitRetries = 8

func generateCommitID() string {
	host, _ := os.Hostname()
	if len(host) > 16 {
		host = host[:16]
	}
	var b [6]byte
	_, _ = io.ReadFull(rand.Reader, b[:])
	if host == "" {
		return hex.EncodeToString(b[:])
	}
	return host + "-" + hex.EncodeToString(b[:])
}

// loadRemoteManifestRaw fetches and decrypts manifest.zkv without altering snapshot state.
func (s *Syncer) loadRemoteManifestRaw(ctx context.Context) (*Manifest, bool, error) {
	exists, err := s.remoteObjectExists(ctx, s.manifestKey)
	if err != nil {
		return nil, false, err
	}
	if !exists {
		return NewManifest(), false, nil
	}

	rc, err := s.provider.Get(ctx, s.manifestKey)
	if err != nil {
		if os.IsNotExist(err) {
			return NewManifest(), false, nil
		}
		return nil, false, err
	}
	defer rc.Close()

	ciphertext, err := io.ReadAll(rc)
	if err != nil {
		return nil, false, err
	}

	manifest, err := DecryptManifest(ctx, s.vaultKey, ciphertext, s.pool)
	if err != nil {
		return nil, false, err
	}
	return manifest, true, nil
}

// loadRemoteManifest loads manifest.zkv and records its snapshot baseline for optimistic merging.
func (s *Syncer) loadRemoteManifest(ctx context.Context) (*Manifest, bool, error) {
	m, hasRemote, err := s.loadRemoteManifestRaw(ctx)
	if err != nil {
		return nil, false, err
	}
	m.baseSnap = m.Clone()
	return m, hasRemote, nil
}

// saveRemoteManifest performs an optimistic reload -> 3-way merge -> write -> read-back verify loop.
func (s *Syncer) saveRemoteManifest(ctx context.Context, local *Manifest) error {
	if locker, ok := s.provider.(providerLocker); ok {
		release, err := locker.AcquireLock(ctx, "manifest", 30*time.Second)
		if err != nil {
			return fmt.Errorf("failed acquiring manifest lock: %w", err)
		}
		defer release()
	}
	base := local.baseSnap
	if base == nil {
		base = NewManifest()
	}

	for attempt := 0; attempt < maxManifestCommitRetries; attempt++ {
		latest, hasLatest, err := s.loadRemoteManifestRaw(ctx)
		if err != nil {
			// Brief retry if a racing writer briefly disrupted read-back.
			if attempt < maxManifestCommitRetries-1 {
				time.Sleep(time.Duration(20*(attempt+1)) * time.Millisecond)
				continue
			}
			return fmt.Errorf("failed reloading remote manifest before commit: %w", err)
		}

		var candidate *Manifest
		if !hasLatest || (latest.Revision == base.Revision && latest.WriterID == base.WriterID) {
			candidate = local.Clone()
		} else {
			slog.Warn("Concurrent manifest write detected; merging revisions",
				"expectedRev", base.Revision,
				"remoteRev", latest.Revision,
				"remoteWriter", latest.WriterID,
			)
			candidate = MergeManifests(base, local, latest)
		}

		commitID := generateCommitID()
		nextRev := uint64(1)
		if hasLatest {
			nextRev = latest.Revision + 1
		}
		candidate.Version = 1
		candidate.Revision = nextRev
		candidate.WriterID = commitID
		candidate.UpdatedAt = time.Now().UTC()

		ciphertext, err := EncryptManifest(ctx, s.vaultKey, candidate, s.cfg.ChunkSizeSmall, s.cfg.DefaultCipherSuite, s.pool)
		if err != nil {
			return err
		}
		if err := s.provider.Put(ctx, s.manifestKey, bytes.NewReader(ciphertext), int64(len(ciphertext))); err != nil {
			return err
		}

		// Verify our commit is the winning revision on storage (catches simultaneous blind overwrites).
		verify, ok, err := s.loadRemoteManifestRaw(ctx)
		if err == nil && ok && verify.WriterID == commitID && verify.Revision == nextRev {
			// Sync merged result & fresh baseline back into caller's manifest struct.
			*local = *candidate.Clone()
			local.baseSnap = candidate.Clone()
			return nil
		}

		slog.Warn("Manifest commit race detected during verify; retrying merge",
			"attempt", attempt+1,
			"commitID", commitID,
		)
		var jitter [1]byte
		_, _ = io.ReadFull(rand.Reader, jitter[:])
		wait := time.Duration(15+int(jitter[0]%45)+(attempt*15)) * time.Millisecond
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}

	return fmt.Errorf("failed to commit manifest after %d concurrent retries", maxManifestCommitRetries)
}

// MergeManifests performs a zero-data-loss 3-way merge of (base -> local) onto remote.
func MergeManifests(base, local, remote *Manifest) *Manifest {
	if base == nil {
		base = NewManifest()
	}
	initManifestMaps(base)
	initManifestMaps(local)
	initManifestMaps(remote)

	now := time.Now().UTC()
	out := NewManifest()
	out.UpdatedAt = now

	// 1. Merge Files (3-way). Concurrent edits to the same path archive the older revision in Versions.
	fileKeys := make(map[string]struct{})
	for k := range base.Files {
		fileKeys[k] = struct{}{}
	}
	for k := range local.Files {
		fileKeys[k] = struct{}{}
	}
	for k := range remote.Files {
		fileKeys[k] = struct{}{}
	}

	for p := range fileKeys {
		b, inB := base.Files[p]
		l, inL := local.Files[p]
		r, inR := remote.Files[p]

		localSame := (inL == inB) && (!inL || fileEntryEqual(l, b))
		remoteSame := (inR == inB) && (!inR || fileEntryEqual(r, b))

		switch {
		case !inL && !inR:
			continue
		case localSame:
			if inR {
				out.Files[p] = r
			}
		case remoteSame:
			if inL {
				out.Files[p] = l
			}
		case inL && !inR:
			// Edit/create wins over concurrent delete.
			out.Files[p] = l
		case !inL && inR:
			// Edit/create wins over concurrent delete.
			out.Files[p] = r
		default:
			// Both writers modified the same path: keep newer entry live, archive the other into Versions.
			if fileEntryEqual(l, r) {
				out.Files[p] = l
			} else if l.SyncedAt.After(r.SyncedAt) {
				out.Files[p] = l
				archiveVersionLocked(out, p, r, now)
			} else {
				out.Files[p] = r
				archiveVersionLocked(out, p, l, now)
			}
		}
	}

	// 2. Merge Dirs (3-way) + guarantee parent directories for all surviving files.
	dirKeys := make(map[string]struct{})
	for d := range base.Dirs {
		dirKeys[d] = struct{}{}
	}
	for d := range local.Dirs {
		dirKeys[d] = struct{}{}
	}
	for d := range remote.Dirs {
		dirKeys[d] = struct{}{}
	}
	for d := range dirKeys {
		_, inB := base.Dirs[d]
		lt, inL := local.Dirs[d]
		rt, inR := remote.Dirs[d]

		if inL == inB {
			if inR {
				out.Dirs[d] = rt
			}
		} else if inR == inB {
			if inL {
				out.Dirs[d] = lt
			}
		} else if inL {
			out.Dirs[d] = lt
		} else if inR {
			out.Dirs[d] = rt
		}
	}
	for p := range out.Files {
		ensureParentDirs(out, p, now)
	}

	// 3. Merge Favorites (3-way).
	favKeys := make(map[string]struct{})
	for k := range base.Favorites {
		favKeys[k] = struct{}{}
	}
	for k := range local.Favorites {
		favKeys[k] = struct{}{}
	}
	for k := range remote.Favorites {
		favKeys[k] = struct{}{}
	}
	for k := range favKeys {
		bv := base.Favorites[k]
		lv := local.Favorites[k]
		rv := remote.Favorites[k]
		var res bool
		if lv == bv {
			res = rv
		} else {
			res = lv
		}
		if res {
			out.Favorites[k] = true
		}
	}

	// 4. Merge Versions (union deduplicated by ObjectKey, newest first, capped to maxFileVersions).
	verKeys := make(map[string]struct{})
	for k := range out.Versions {
		verKeys[k] = struct{}{}
	}
	for k := range local.Versions {
		verKeys[k] = struct{}{}
	}
	for k := range remote.Versions {
		verKeys[k] = struct{}{}
	}
	limit := maxFileVersions()
	for p := range verKeys {
		seen := make(map[string]bool)
		if live, ok := out.Files[p]; ok && live.ObjectKey != "" {
			seen[live.ObjectKey] = true
		}
		var combined []VersionEntry
		for _, list := range [][]VersionEntry{out.Versions[p], local.Versions[p], remote.Versions[p]} {
			for _, v := range list {
				if v.ObjectKey != "" && !seen[v.ObjectKey] {
					seen[v.ObjectKey] = true
					combined = append(combined, v)
				}
			}
		}
		if len(combined) > limit {
			combined = combined[:limit]
		}
		if len(combined) > 0 {
			out.Versions[p] = combined
		}
	}

	// 5. Merge Trash (3-way by Trash ID).
	trashKeys := make(map[string]struct{})
	for id := range base.Trash {
		trashKeys[id] = struct{}{}
	}
	for id := range local.Trash {
		trashKeys[id] = struct{}{}
	}
	for id := range remote.Trash {
		trashKeys[id] = struct{}{}
	}
	for id := range trashKeys {
		_, inB := base.Trash[id]
		lt, inL := local.Trash[id]
		rt, inR := remote.Trash[id]

		if inL == inB {
			if inR {
				out.Trash[id] = rt
			}
		} else if inR == inB {
			if inL {
				out.Trash[id] = lt
			}
		} else if inL {
			out.Trash[id] = lt
		} else if inR {
			out.Trash[id] = rt
		}
	}

	return out
}

func fileEntryEqual(a, b FileEntry) bool {
	return a.ObjectKey == b.ObjectKey && a.SHA256 == b.SHA256 && a.Size == b.Size
}
