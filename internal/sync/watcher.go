package sync

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// fileMeta captures lightweight filesystem attributes to detect edits, additions, and deletions.
type fileMeta struct {
	Size    int64
	ModTime int64
}

// Watcher monitors a local directory and runs debounced bidirectional syncs with periodic remote polling.
type Watcher struct {
	syncer       *Syncer
	pollInterval time.Duration
	debounce     time.Duration
	remotePoll   time.Duration
}

// NewWatcher configures a portable polling watcher safe for Docker bind mounts.
func NewWatcher(syncer *Syncer, pollInterval, debounce, remotePoll time.Duration) *Watcher {
	if pollInterval <= 0 {
		pollInterval = 2 * time.Second
	}
	if debounce <= 0 {
		debounce = 3 * time.Second
	}
	if remotePoll <= 0 {
		remotePoll = 15 * time.Second
	}
	return &Watcher{
		syncer:       syncer,
		pollInterval: pollInterval,
		debounce:     debounce,
		remotePoll:   remotePoll,
	}
}

// Run performs an initial bidirectional sync and continuously merges local and remote changes until canceled.
func (w *Watcher) Run(ctx context.Context, localDir string) error {
	slog.Info("Starting bidirectional watch daemon",
		"dir", localDir,
		"pollInterval", w.pollInterval.String(),
		"debounce", w.debounce.String(),
		"remotePoll", w.remotePoll.String(),
	)

	lastRemoteETag := ""
	hasLastRemoteETag := false

	stats, err := w.syncer.Sync(ctx, localDir)
	if err != nil {
		slog.Error("Initial watch sync failed", "dir", localDir, "error", err)
	} else {
		slog.Info("Initial watch sync complete",
			"uploaded", stats.Uploaded,
			"downloaded", stats.Downloaded,
			"deleted", stats.Deleted,
			"localDeleted", stats.LocalDeleted,
			"conflicts", stats.Conflicts,
			"skipped", stats.Skipped,
		)
		if etag, exists, etagErr := w.syncer.RemoteManifestETag(ctx); etagErr == nil {
			if exists {
				lastRemoteETag = etag
			}
			hasLastRemoteETag = true
		}
	}

	baseline, err := snapshotDir(localDir)
	if err != nil {
		return err
	}

	ticker := time.NewTicker(w.pollInterval)
	defer ticker.Stop()

	dirty := false
	var lastChange time.Time
	lastRemoteSync := time.Now()

	for {
		select {
		case <-ctx.Done():
			slog.Info("Watch daemon stopping gracefully")
			return nil
		case <-ticker.C:
			current, err := snapshotDir(localDir)
			if err != nil {
				slog.Warn("Failed to scan watch directory", "dir", localDir, "error", err)
				continue
			}

			if !snapshotsEqual(baseline, current) {
				baseline = current
				dirty = true
				lastChange = time.Now()
				slog.Debug("Local change detected, waiting for debounce", "dir", localDir)
				continue
			}

			shouldSyncLocal := dirty && time.Since(lastChange) >= w.debounce
			shouldSyncRemote := !dirty && time.Since(lastRemoteSync) >= w.remotePoll

			// On idle remote polls, skip full manifest download/decryption if the remote ETag has not changed.
			if shouldSyncRemote && !shouldSyncLocal && hasLastRemoteETag {
				etag, exists, etagErr := w.syncer.RemoteManifestETag(ctx)
				if etagErr == nil {
					unchanged := (!exists && lastRemoteETag == "") || (exists && etag != "" && etag == lastRemoteETag)
					if unchanged {
						lastRemoteSync = time.Now()
						continue
					}
				}
			}

			if shouldSyncLocal || shouldSyncRemote {
				stats, err := w.syncer.Sync(ctx, localDir)
				if err != nil {
					slog.Error("Watch sync failed", "dir", localDir, "error", err)
					continue
				}

				if stats.Uploaded > 0 || stats.Downloaded > 0 || stats.Deleted > 0 || stats.LocalDeleted > 0 || stats.Conflicts > 0 {
					slog.Info("Watch sync complete",
						"uploaded", stats.Uploaded,
						"downloaded", stats.Downloaded,
						"deleted", stats.Deleted,
						"localDeleted", stats.LocalDeleted,
						"conflicts", stats.Conflicts,
						"skipped", stats.Skipped,
					)
				}

				if etag, exists, etagErr := w.syncer.RemoteManifestETag(ctx); etagErr == nil {
					if exists {
						lastRemoteETag = etag
					} else {
						lastRemoteETag = ""
					}
					hasLastRemoteETag = true
				}

				// Refresh baseline after sync so pulled changes do not trigger a follow-up cycle.
				if updated, snapErr := snapshotDir(localDir); snapErr == nil {
					baseline = updated
				}
				dirty = false
				lastRemoteSync = time.Now()
			}
		}
	}
}

// snapshotDir builds a map of relative paths to size and modification timestamp.
func snapshotDir(localDir string) (map[string]fileMeta, error) {
	snap := make(map[string]fileMeta)
	err := filepath.Walk(localDir, func(filePath string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if info.IsDir() {
			if info.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(info.Name(), ".zkv") || strings.HasSuffix(info.Name(), ".truesync.tmp") {
			return nil
		}
		rel, err := filepath.Rel(localDir, filePath)
		if err != nil {
			return err
		}
		snap[filepath.ToSlash(rel)] = fileMeta{
			Size:    info.Size(),
			ModTime: info.ModTime().UnixNano(),
		}
		return nil
	})
	return snap, err
}

// snapshotsEqual returns true when two directory metadata snapshots match exactly.
func snapshotsEqual(a, b map[string]fileMeta) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		if vb, ok := b[k]; !ok || va != vb {
			return false
		}
	}
	return true
}
