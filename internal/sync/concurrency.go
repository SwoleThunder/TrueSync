package sync

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"

	"github.com/zkvault/vault/internal/providers"
)

type providerLocker interface {
	AcquireLock(ctx context.Context, name string, ttl time.Duration) (func() error, error)
}

const maxManifestCommitRetries = 16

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

func (s *Syncer) updateManifestCache(m *Manifest, etag string, hasRemote bool) {
	s.manifestCacheMu.Lock()
	if hasRemote && m != nil {
		s.cachedManifest = m.Clone()
		s.cachedManifestETag = etag
		s.cachedHasRemote = true
		s.cachedManifestAt = time.Now()
	} else {
		s.cachedManifest = nil
		s.cachedManifestETag = ""
		s.cachedHasRemote = false
		s.cachedManifestAt = time.Time{}
	}
	s.manifestCacheMu.Unlock()
}

func (s *Syncer) invalidateManifestCache() {
	s.manifestCacheMu.Lock()
	s.cachedManifest = nil
	s.cachedManifestETag = ""
	s.cachedHasRemote = false
	s.cachedManifestAt = time.Time{}
	s.manifestCacheMu.Unlock()
}

// RemoteManifestETag returns the remote manifest's current ETag via a single O(1) HEAD/Stat call.
func (s *Syncer) RemoteManifestETag(ctx context.Context) (string, bool, error) {
	info, err := s.provider.Stat(ctx, s.manifestKey)
	if err != nil {
		if os.IsNotExist(err) {
			return "", false, nil
		}
		return "", false, err
	}
	return info.ETag, true, nil
}

// loadRemoteManifestWithETag captures the remote ETag via O(1) Stat before reading ciphertext so PutIfMatch
// can never overwrite a newer revision written between Stat and Get.
func (s *Syncer) loadRemoteManifestWithETag(ctx context.Context) (*Manifest, string, bool, error) {
	info, err := s.provider.Stat(ctx, s.manifestKey)
	if err != nil {
		if os.IsNotExist(err) {
			return NewManifest(), "", false, nil
		}
		return nil, "", false, err
	}

	rc, err := s.provider.Get(ctx, s.manifestKey)
	if err != nil {
		if os.IsNotExist(err) {
			return NewManifest(), "", false, nil
		}
		return nil, "", false, err
	}
	defer rc.Close()

	ciphertext, err := io.ReadAll(rc)
	if err != nil {
		if os.IsNotExist(err) {
			return NewManifest(), "", false, nil
		}
		return nil, "", false, err
	}

	manifest, err := DecryptManifest(ctx, s.vaultKey, ciphertext, s.pool)
	if err != nil {
		return nil, "", false, err
	}
	return manifest, info.ETag, true, nil
}

// loadRemoteManifestCachedByETag reuses the cached manifest when a lightweight HEAD/Stat ETag matches.
func (s *Syncer) loadRemoteManifestCachedByETag(ctx context.Context) (*Manifest, bool, error) {
	info, err := s.provider.Stat(ctx, s.manifestKey)
	if err != nil {
		if os.IsNotExist(err) {
			s.invalidateManifestCache()
			return NewManifest(), false, nil
		}
		return nil, false, err
	}

	s.manifestCacheMu.Lock()
	if s.cachedManifest != nil && s.cachedHasRemote && info.ETag != "" && s.cachedManifestETag == info.ETag {
		s.cachedManifestAt = time.Now()
		snap := s.cachedManifest.Clone()
		s.manifestCacheMu.Unlock()
		return snap, true, nil
	}
	s.manifestCacheMu.Unlock()

	rc, err := s.provider.Get(ctx, s.manifestKey)
	if err != nil {
		if os.IsNotExist(err) {
			s.invalidateManifestCache()
			return NewManifest(), false, nil
		}
		return nil, false, err
	}
	defer rc.Close()

	ciphertext, err := io.ReadAll(rc)
	if err != nil {
		if os.IsNotExist(err) {
			s.invalidateManifestCache()
			return NewManifest(), false, nil
		}
		return nil, false, err
	}

	manifest, err := DecryptManifest(ctx, s.vaultKey, ciphertext, s.pool)
	if err != nil {
		return nil, false, err
	}
	s.updateManifestCache(manifest, info.ETag, true)
	return manifest.Clone(), true, nil
}

// statEntryFast resolves a FileEntry from RAM within ManifestCacheTTLMS (0 S3 calls during rapid video Range bursts)
// and falls back to an ETag-validated lookup on cache miss or expiry.
func (s *Syncer) statEntryFast(ctx context.Context, cleanPath string) (FileEntry, error) {
	ttl := time.Duration(s.cfg.ManifestCacheTTLMS) * time.Millisecond
	if ttl > 0 {
		s.manifestCacheMu.Lock()
		if s.cachedManifest != nil && s.cachedHasRemote && time.Since(s.cachedManifestAt) < ttl {
			if entry, ok := s.cachedManifest.Files[cleanPath]; ok {
				s.manifestCacheMu.Unlock()
				return entry, nil
			}
		}
		s.manifestCacheMu.Unlock()
	}

	manifest, hasRemote, err := s.loadRemoteManifestCachedByETag(ctx)
	if err != nil {
		return FileEntry{}, err
	}
	if !hasRemote {
		return FileEntry{}, os.ErrNotExist
	}
	entry, ok := manifest.Files[cleanPath]
	if !ok {
		return FileEntry{}, os.ErrNotExist
	}
	return entry, nil
}

// loadRemoteManifestRaw fetches and decrypts manifest.zkv without altering snapshot state.
func (s *Syncer) loadRemoteManifestRaw(ctx context.Context) (*Manifest, bool, error) {
	m, _, hasRemote, err := s.loadRemoteManifestWithETag(ctx)
	return m, hasRemote, err
}

// loadRemoteManifest loads manifest.zkv and records its snapshot baseline for optimistic merging.
func (s *Syncer) loadRemoteManifest(ctx context.Context) (*Manifest, bool, error) {
	m, etag, hasRemote, err := s.loadRemoteManifestWithETag(ctx)
	if err != nil {
		return nil, false, err
	}
	if hasRemote {
		s.updateManifestCache(m, etag, true)
	}
	m.baseSnap = m.Clone()
	return m, hasRemote, nil
}

// saveRemoteManifest performs a reload -> 3-way merge -> conditional CAS write (If-Match / If-None-Match)
// loop, falling back to Put + read-back verification if a storage backend lacks conditional writes.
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

	casPutter, useCAS := s.provider.(providers.ConditionalPutter)

	for attempt := 0; attempt < maxManifestCommitRetries; attempt++ {
		latest, remoteETag, hasLatest, err := s.loadRemoteManifestWithETag(ctx)
		if err != nil {
			if attempt < maxManifestCommitRetries-1 {
				if err := waitCommitRetry(ctx, attempt); err != nil {
					return err
				}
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

		// Primary path: atomic server-side compare-and-swap via ETag precondition.
		if useCAS && (!hasLatest || remoteETag != "") {
			expectedETag := ""
			if hasLatest {
				expectedETag = remoteETag
			}
			newETag, err := casPutter.PutIfMatch(ctx, s.manifestKey, bytes.NewReader(ciphertext), int64(len(ciphertext)), expectedETag)
			if err == nil {
				*local = *candidate.Clone()
				local.baseSnap = candidate.Clone()
				s.updateManifestCache(candidate, newETag, true)
				return nil
			}
			if errors.Is(err, providers.ErrPreconditionFailed) {
				slog.Warn("Manifest conditional write conflicted with another device; retrying merge",
					"attempt", attempt+1,
					"commitID", commitID,
				)
				if err := waitCommitRetry(ctx, attempt); err != nil {
					return err
				}
				continue
			}
			if errors.Is(err, providers.ErrNotSupported) {
				slog.Warn("Storage backend does not support conditional writes; falling back to optimistic verify")
				useCAS = false
			} else {
				return err
			}
		}

		// Fallback path for backends without conditional write support: Put + read-back verification.
		if err := s.provider.Put(ctx, s.manifestKey, bytes.NewReader(ciphertext), int64(len(ciphertext))); err != nil {
			return err
		}

		verify, verifyETag, ok, err := s.loadRemoteManifestWithETag(ctx)
		if err == nil && ok && verify.WriterID == commitID && verify.Revision == nextRev {
			*local = *candidate.Clone()
			local.baseSnap = candidate.Clone()
			s.updateManifestCache(candidate, verifyETag, true)
			return nil
		}

		slog.Warn("Manifest commit race detected during verify; retrying merge",
			"attempt", attempt+1,
			"commitID", commitID,
		)
		if err := waitCommitRetry(ctx, attempt); err != nil {
			return err
		}
	}

	return fmt.Errorf("failed to commit manifest after %d concurrent retries", maxManifestCommitRetries)
}

// waitCommitRetry pauses with randomized jitter to break lockstep retries between racing devices.
func waitCommitRetry(ctx context.Context, attempt int) error {
	var jitter [1]byte
	_, _ = io.ReadFull(rand.Reader, jitter[:])
	wait := time.Duration(15+int(jitter[0]%45)+(attempt*15)) * time.Millisecond
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(wait):
		return nil
	}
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
			out.Files[p] = l
		case !inL && inR:
			out.Files[p] = r
		default:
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

	// 6. Merge Paired Devices (3-way by Device ID, keeping the freshest LastSeen timestamp).
	devKeys := make(map[string]struct{})
	for id := range base.Devices {
		devKeys[id] = struct{}{}
	}
	for id := range local.Devices {
		devKeys[id] = struct{}{}
	}
	for id := range remote.Devices {
		devKeys[id] = struct{}{}
	}
	for id := range devKeys {
		b, inB := base.Devices[id]
		l, inL := local.Devices[id]
		r, inR := remote.Devices[id]

		localSame := (inL == inB) && (!inL || l == b)
		remoteSame := (inR == inB) && (!inR || r == b)

		switch {
		case !inL && !inR:
			continue
		case localSame:
			if inR {
				out.Devices[id] = r
			}
		case remoteSame:
			if inL {
				out.Devices[id] = l
			}
		case inL && !inR:
			out.Devices[id] = l
		case !inL && inR:
			out.Devices[id] = r
		default:
			if l.LastSeen.After(r.LastSeen) {
				out.Devices[id] = l
			} else {
				out.Devices[id] = r
			}
		}
	}

	return out
}

func fileEntryEqual(a, b FileEntry) bool {
	return a.ObjectKey == b.ObjectKey && a.SHA256 == b.SHA256 && a.Size == b.Size
}
