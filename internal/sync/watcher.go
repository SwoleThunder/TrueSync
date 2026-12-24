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

// Watcher monitors a local directory and triggers debounced zero-knowledge pushes on change.
type Watcher struct {
	syncer       *Syncer
	pollInterval time.Duration
	debounce     time.Duration
}

// NewWatcher configures a portable polling watcher safe for Docker bind mounts.
func NewWatcher(syncer *Syncer, pollInterval, debounce time.Duration) *Watcher {
	if pollInterval <= 0 {
		pollInterval = 2 * time.Second
	}
	if debounce <= 0 {
		debounce = 3 * time.Second
	}
	return &Watcher{
		syncer:       syncer,
		pollInterval: pollInterval,
		debounce:     debounce,
	}
}

// Run performs an initial push and continuously syncs detected changes until ctx is canceled.
func (w *Watcher) Run(ctx context.Context, localDir string) error {
	slog.Info("Starting watch daemon", "dir", localDir, "pollInterval", w.pollInterval.String(), "debounce", w.debounce.String())

	// Initial startup synchronization
	stats, err := w.syncer.Push(ctx, localDir)
	if err != nil {
		slog.Error("Initial watch push failed", "dir", localDir, "error", err)
	} else {
		slog.Info("Initial watch sync complete", "uploaded", stats.Uploaded, "deleted", stats.Deleted, "skipped", stats.Skipped)
	}

	baseline, err := snapshotDir(localDir)
	if err != nil {
		return err
	}

	ticker := time.NewTicker(w.pollInterval)
	defer ticker.Stop()

	dirty := false
	var lastChange time.Time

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
				slog.Debug("Change detected in watch directory, waiting for debounce", "dir", localDir)
				continue
			}

			if dirty && time.Since(lastChange) >= w.debounce {
				stats, err := w.syncer.Push(ctx, localDir)
				if err != nil {
					slog.Error("Watch push failed", "dir", localDir, "error", err)
				} else {
					slog.Info("Watch sync complete", "uploaded", stats.Uploaded, "deleted", stats.Deleted, "skipped", stats.Skipped)
					dirty = false
				}
			}
		}
	}
}

// snapshotDir builds a map of relative paths to size and modification timestamp.
func snapshotDir(localDir string) (map[string]fileMeta, error) {
	snap := make(map[string]fileMeta)
	err := filepath.Walk(localDir, func(path string, info os.FileInfo, walkErr error) error {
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
		rel, err := filepath.Rel(localDir, path)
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
