package cli

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"
	"github.com/zkvault/vault/internal/config"
	"github.com/zkvault/vault/internal/engine"
	"github.com/zkvault/vault/internal/server"
	truesync "github.com/zkvault/vault/internal/sync"
)

// init binds the WebDAV & Browser UI server handler to serveCmd.
func init() {
	serveCmd.Run = runServe
}

// runServe starts the in-memory zero-knowledge WebDAV and Browser Vault UI server.
func runServe(cmd *cobra.Command, args []string) {
	cfg := config.LoadConfig()
	if serveAddr != "" {
		cfg.ServeAddr = serveAddr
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
	srv := server.New(cfg, syncer)
	if err := srv.ListenAndServe(ctx); err != nil {
		slog.Error("Vault server stopped with error", "error", err)
		os.Exit(1)
	}
}
