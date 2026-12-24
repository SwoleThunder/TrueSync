package cli

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"github.com/zkvault/vault/internal/config"
	"github.com/zkvault/vault/internal/engine"
	truesync "github.com/zkvault/vault/internal/sync"
)

// init binds the watch daemon handler to the registered Cobra command.
func init() {
	watchCmd.Run = runWatch
}

// runWatch launches a continuous debounced bidirectional watcher that handles SIGINT/SIGTERM cleanly.
func runWatch(cmd *cobra.Command, args []string) {
	cfg := config.LoadConfig()
	targetDir := cfg.VaultSyncPath
	if len(args) > 0 {
		targetDir = args[0]
	}

	vaultKey, err := loadVaultKey(cfg)
	if err != nil {
		slog.Error("Key loading failed", "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	provider, err := truesync.NewProvider(ctx, cfg)
	if err != nil {
		slog.Error("Failed to initialize storage provider", "provider", cfg.StorageProvider, "error", err)
		os.Exit(1)
	}

	pool := engine.NewPool(cfg.MaxWorkers)
	pool.Start(ctx)
	defer pool.Close()

	syncer := truesync.NewSyncer(cfg, provider, vaultKey, pool)
	watcher := truesync.NewWatcher(
		syncer,
		time.Duration(cfg.SyncPollIntervalSec)*time.Second,
		time.Duration(cfg.SyncDebounceSec)*time.Second,
		time.Duration(cfg.SyncRemotePollSec)*time.Second,
	)

	if err := watcher.Run(ctx, targetDir); err != nil {
		slog.Error("Watch daemon exited with error", "error", err)
		os.Exit(1)
	}
}
