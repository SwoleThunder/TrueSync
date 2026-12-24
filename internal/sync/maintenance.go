package sync

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zkvault/vault/internal/crypto/v1"
)

// DoctorReport summarizes vault health across manifest entries and raw remote blobs.
type DoctorReport struct {
	ManifestPresent    bool     `json:"manifest_present"`
	ActiveFiles        int      `json:"active_files"`
	ArchivedVersions   int      `json:"archived_versions"`
	TrashItems         int      `json:"trash_items"`
	TotalRemoteObjects int      `json:"total_remote_objects"`
	HealthyObjects     int      `json:"healthy_objects"`
	MissingObjects     []string `json:"missing_objects"`
	CorruptObjects     []string `json:"corrupt_objects"`
	OrphanObjects      []string `json:"orphan_objects"`
}

// GCResult summarizes orphaned objects detected or removed by garbage collection.
type GCResult struct {
	DryRun         bool     `json:"dry_run"`
	OrphanCount    int      `json:"orphan_count"`
	ReclaimedBytes int64    `json:"reclaimed_bytes"`
	OrphanKeys     []string `json:"orphan_keys"`
}

func maxFileVersions() int {
	if raw := os.Getenv("MAX_FILE_VERSIONS"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			return n
		}
	}
	return 10
}

func generateTrashID() (string, error) {
	buf := make([]byte, 6)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// archiveVersionLocked prepends an overwritten FileEntry to manifest.Versions and returns pruned keys.
func archiveVersionLocked(m *Manifest, relPath string, old FileEntry, now time.Time) []string {
	if old.ObjectKey == "" {
		return nil
	}
	initManifestMaps(m)
	entry := VersionEntry{
		ObjectKey:  old.ObjectKey,
		SHA256:     old.SHA256,
		Size:       old.Size,
		ModTime:    old.ModTime,
		SyncedAt:   old.SyncedAt,
		ArchivedAt: now,
	}
	list := append([]VersionEntry{entry}, m.Versions[relPath]...)
	limit := maxFileVersions()
	var pruned []string
	if len(list) > limit {
		for _, drop := range list[limit:] {
			if drop.ObjectKey != "" {
				pruned = append(pruned, drop.ObjectKey)
			}
		}
		list = list[:limit]
	}
	m.Versions[relPath] = list
	return pruned
}

// collectReferencedKeys returns every object key referenced by live files, versions, trash, or the manifest itself.
func collectReferencedKeys(m *Manifest, manifestKey string) map[string]bool {
	refs := make(map[string]bool)
	if manifestKey != "" {
		refs[manifestKey] = true
	}
	for _, f := range m.Files {
		if f.ObjectKey != "" {
			refs[f.ObjectKey] = true
		}
	}
	for _, list := range m.Versions {
		for _, v := range list {
			if v.ObjectKey != "" {
				refs[v.ObjectKey] = true
			}
		}
	}
	for _, t := range m.Trash {
		if t.Entry.ObjectKey != "" {
			refs[t.Entry.ObjectKey] = true
		}
	}
	return refs
}

// SoftDeletePath moves a file or folder's files into encrypted Trash without purging their remote blobs.
func (s *Syncer) SoftDeletePath(ctx context.Context, relPath string) (int, error) {
	cleanPath, err := CleanRelPath(relPath)
	if err != nil {
		return 0, err
	}

	manifest, hasRemote, err := s.loadRemoteManifest(ctx)
	if err != nil {
		return 0, err
	}
	if !hasRemote {
		return 0, nil
	}

	prefix := cleanPath + "/"
	var filesToTrash []string
	var dirsToDelete []string

	for p := range manifest.Files {
		if p == cleanPath || strings.HasPrefix(p, prefix) {
			filesToTrash = append(filesToTrash, p)
		}
	}
	for d := range manifest.Dirs {
		if d == cleanPath || strings.HasPrefix(d, prefix) {
			dirsToDelete = append(dirsToDelete, d)
		}
	}

	totalRemoved := len(filesToTrash) + len(dirsToDelete)
	if totalRemoved == 0 {
		return 0, nil
	}

	now := time.Now().UTC()
	for _, p := range filesToTrash {
		id, err := generateTrashID()
		if err != nil {
			return 0, err
		}
		manifest.Trash[id] = TrashEntry{
			ID:           id,
			OriginalPath: p,
			Entry:        manifest.Files[p],
			DeletedAt:    now,
		}
		delete(manifest.Files, p)
	}
	for _, d := range dirsToDelete {
		delete(manifest.Dirs, d)
	}
	for fav := range manifest.Favorites {
		if fav == cleanPath || strings.HasPrefix(fav, prefix) {
			delete(manifest.Favorites, fav)
		}
	}
	manifest.UpdatedAt = now

	if err := s.saveRemoteManifest(ctx, manifest); err != nil {
		return 0, fmt.Errorf("failed to move path to trash: %w", err)
	}

	slog.Info("Moved vault path to trash", "path", cleanPath, "trashedFiles", len(filesToTrash), "removedDirs", len(dirsToDelete))
	return totalRemoved, nil
}

// ListTrash returns all soft-deleted files ordered newest-deleted first.
func (s *Syncer) ListTrash(ctx context.Context) ([]TrashEntry, error) {
	manifest, hasRemote, err := s.loadRemoteManifest(ctx)
	if err != nil {
		return nil, err
	}
	if !hasRemote {
		return []TrashEntry{}, nil
	}
	items := make([]TrashEntry, 0, len(manifest.Trash))
	for _, item := range manifest.Trash {
		items = append(items, item)
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].DeletedAt.After(items[j].DeletedAt)
	})
	return items, nil
}

// RestoreTrash restores a trashed file by ID or original path, archiving any current live file first.
func (s *Syncer) RestoreTrash(ctx context.Context, idOrPath string) (string, error) {
	manifest, hasRemote, err := s.loadRemoteManifest(ctx)
	if err != nil {
		return "", err
	}
	if !hasRemote {
		return "", os.ErrNotExist
	}

	var matchedID string
	var matched TrashEntry

	if item, ok := manifest.Trash[idOrPath]; ok {
		matchedID = idOrPath
		matched = item
	} else {
		cleanTarget, _ := CleanRelPath(idOrPath)
		for id, item := range manifest.Trash {
			if item.OriginalPath == cleanTarget && (matchedID == "" || item.DeletedAt.After(matched.DeletedAt)) {
				matchedID = id
				matched = item
			}
		}
	}
	if matchedID == "" {
		return "", os.ErrNotExist
	}

	now := time.Now().UTC()
	var pruned []string
	if existing, exists := manifest.Files[matched.OriginalPath]; exists && existing.ObjectKey != matched.Entry.ObjectKey {
		pruned = archiveVersionLocked(manifest, matched.OriginalPath, existing, now)
	}

	ensureParentDirs(manifest, matched.OriginalPath, now)
	manifest.Files[matched.OriginalPath] = matched.Entry
	delete(manifest.Trash, matchedID)
	manifest.UpdatedAt = now

	if err := s.saveRemoteManifest(ctx, manifest); err != nil {
		return "", fmt.Errorf("failed to restore from trash: %w", err)
	}

	refs := collectReferencedKeys(manifest, s.manifestKey)
	for _, key := range pruned {
		if !refs[key] {
			_ = s.provider.Delete(ctx, key)
		}
	}

	slog.Info("Restored file from trash", "id", matchedID, "path", matched.OriginalPath)
	return matched.OriginalPath, nil
}

// PurgeTrash permanently removes one item from Trash and deletes its remote blob if unreferenced.
func (s *Syncer) PurgeTrash(ctx context.Context, id string) error {
	manifest, hasRemote, err := s.loadRemoteManifest(ctx)
	if err != nil {
		return err
	}
	if !hasRemote {
		return os.ErrNotExist
	}
	item, ok := manifest.Trash[id]
	if !ok {
		return os.ErrNotExist
	}

	delete(manifest.Trash, id)
	manifest.UpdatedAt = time.Now().UTC()

	if err := s.saveRemoteManifest(ctx, manifest); err != nil {
		return fmt.Errorf("failed to purge trash item: %w", err)
	}

	refs := collectReferencedKeys(manifest, s.manifestKey)
	if item.Entry.ObjectKey != "" && !refs[item.Entry.ObjectKey] {
		if err := s.provider.Delete(ctx, item.Entry.ObjectKey); err != nil {
			slog.Warn("Failed deleting purged trash blob", "objectKey", item.Entry.ObjectKey, "error", err)
		}
	}
	return nil
}

// EmptyTrash permanently purges all items in Trash and deletes unreferenced blobs.
func (s *Syncer) EmptyTrash(ctx context.Context) (int, error) {
	manifest, hasRemote, err := s.loadRemoteManifest(ctx)
	if err != nil {
		return 0, err
	}
	if !hasRemote || len(manifest.Trash) == 0 {
		return 0, nil
	}

	var candidateKeys []string
	count := len(manifest.Trash)
	for _, item := range manifest.Trash {
		if item.Entry.ObjectKey != "" {
			candidateKeys = append(candidateKeys, item.Entry.ObjectKey)
		}
	}
	manifest.Trash = make(map[string]TrashEntry)
	manifest.UpdatedAt = time.Now().UTC()

	if err := s.saveRemoteManifest(ctx, manifest); err != nil {
		return 0, fmt.Errorf("failed to empty trash: %w", err)
	}

	refs := collectReferencedKeys(manifest, s.manifestKey)
	for _, key := range candidateKeys {
		if !refs[key] {
			_ = s.provider.Delete(ctx, key)
		}
	}

	slog.Info("Emptied vault trash", "purgedCount", count)
	return count, nil
}

// ListVersions returns archived previous revisions for relPath (newest first).
func (s *Syncer) ListVersions(ctx context.Context, relPath string) ([]VersionEntry, error) {
	cleanPath, err := CleanRelPath(relPath)
	if err != nil {
		return nil, err
	}
	manifest, hasRemote, err := s.loadRemoteManifest(ctx)
	if err != nil {
		return nil, err
	}
	if !hasRemote {
		return []VersionEntry{}, nil
	}
	list := manifest.Versions[cleanPath]
	if list == nil {
		return []VersionEntry{}, nil
	}
	return list, nil
}

// RestoreVersion promotes a historical revision back to the live file and archives the current one.
func (s *Syncer) RestoreVersion(ctx context.Context, relPath, objectKeyOrPrefix string) error {
	cleanPath, err := CleanRelPath(relPath)
	if err != nil {
		return err
	}
	manifest, hasRemote, err := s.loadRemoteManifest(ctx)
	if err != nil {
		return err
	}
	if !hasRemote {
		return os.ErrNotExist
	}

	versions := manifest.Versions[cleanPath]
	matchIdx := -1
	for i, ver := range versions {
		if ver.ObjectKey == objectKeyOrPrefix || strings.HasPrefix(ver.ObjectKey, objectKeyOrPrefix) {
			matchIdx = i
			break
		}
	}
	if matchIdx == -1 {
		return os.ErrNotExist
	}

	chosen := versions[matchIdx]
	remaining := append([]VersionEntry{}, versions[:matchIdx]...)
	remaining = append(remaining, versions[matchIdx+1:]...)
	manifest.Versions[cleanPath] = remaining

	now := time.Now().UTC()
	var pruned []string
	if current, exists := manifest.Files[cleanPath]; exists && current.ObjectKey != chosen.ObjectKey {
		pruned = archiveVersionLocked(manifest, cleanPath, current, now)
	}

	ensureParentDirs(manifest, cleanPath, now)
	manifest.Files[cleanPath] = FileEntry{
		ObjectKey: chosen.ObjectKey,
		SHA256:    chosen.SHA256,
		Size:      chosen.Size,
		ModTime:   chosen.ModTime,
		SyncedAt:  now,
	}
	manifest.UpdatedAt = now

	if err := s.saveRemoteManifest(ctx, manifest); err != nil {
		return fmt.Errorf("failed to restore version: %w", err)
	}

	refs := collectReferencedKeys(manifest, s.manifestKey)
	for _, key := range pruned {
		if !refs[key] {
			_ = s.provider.Delete(ctx, key)
		}
	}

	slog.Info("Restored historical file version", "path", cleanPath, "objectKey", chosen.ObjectKey)
	return nil
}

// Doctor audits every referenced object for presence + valid ZKV1 headers and finds orphaned blobs.
func (s *Syncer) Doctor(ctx context.Context) (DoctorReport, error) {
	report := DoctorReport{
		MissingObjects: []string{},
		CorruptObjects: []string{},
		OrphanObjects:  []string{},
	}

	rawKeys, err := s.provider.List(ctx, "")
	if err != nil {
		return report, fmt.Errorf("failed listing remote objects: %w", err)
	}
	remoteSet := make(map[string]bool, len(rawKeys))
	for _, k := range rawKeys {
		remoteSet[strings.TrimPrefix(filepath.ToSlash(k), "./")] = true
	}
	report.TotalRemoteObjects = len(remoteSet)

	manifest, hasRemote, err := s.loadRemoteManifest(ctx)
	if err != nil {
		return report, fmt.Errorf("failed decrypting remote manifest: %w", err)
	}
	report.ManifestPresent = hasRemote
	report.ActiveFiles = len(manifest.Files)
	report.TrashItems = len(manifest.Trash)
	for _, vlist := range manifest.Versions {
		report.ArchivedVersions += len(vlist)
	}

	refs := collectReferencedKeys(manifest, s.manifestKey)
	for key := range refs {
		if key == s.manifestKey {
			continue
		}
		if !remoteSet[key] {
			report.MissingObjects = append(report.MissingObjects, key)
			continue
		}
		if ok := s.verifyZKV1Header(ctx, key); !ok {
			report.CorruptObjects = append(report.CorruptObjects, key)
			continue
		}
		report.HealthyObjects++
	}

	for key := range remoteSet {
		if !refs[key] {
			report.OrphanObjects = append(report.OrphanObjects, key)
		}
	}

	sort.Strings(report.MissingObjects)
	sort.Strings(report.CorruptObjects)
	sort.Strings(report.OrphanObjects)
	return report, nil
}

// GC identifies (and when dryRun=false, deletes) unreferenced orphaned objects on the storage backend.
func (s *Syncer) GC(ctx context.Context, dryRun bool) (GCResult, error) {
	result := GCResult{
		DryRun:     dryRun,
		OrphanKeys: []string{},
	}

	rawKeys, err := s.provider.List(ctx, "")
	if err != nil {
		return result, err
	}
	manifest, _, err := s.loadRemoteManifest(ctx)
	if err != nil {
		return result, err
	}

	refs := collectReferencedKeys(manifest, s.manifestKey)
	for _, rawKey := range rawKeys {
		norm := strings.TrimPrefix(filepath.ToSlash(rawKey), "./")
		if refs[norm] {
			continue
		}
		if info, err := s.provider.Stat(ctx, rawKey); err == nil {
			result.ReclaimedBytes += info.Size
		}
		if !dryRun {
			if err := s.provider.Delete(ctx, rawKey); err != nil {
				return result, fmt.Errorf("failed deleting orphan %s: %w", rawKey, err)
			}
		}
		result.OrphanKeys = append(result.OrphanKeys, norm)
	}
	sort.Strings(result.OrphanKeys)
	result.OrphanCount = len(result.OrphanKeys)
	return result, nil
}

func (s *Syncer) verifyZKV1Header(ctx context.Context, key string) bool {
	rc, err := s.provider.GetRange(ctx, key, 0, 19)
	if err != nil {
		rc, err = s.provider.Get(ctx, key)
		if err != nil {
			return false
		}
	}
	defer rc.Close()

	hdr := make([]byte, 20)
	if _, err := io.ReadFull(rc, hdr); err != nil {
		return false
	}
	return string(hdr[0:4]) == v1.MagicBytes && binary.BigEndian.Uint16(hdr[4:6]) == v1.Version
}
