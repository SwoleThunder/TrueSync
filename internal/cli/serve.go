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

func init() {
	serveCmd.Run = runServe
}

// runServe starts vault serve unlocked if a key/passphrase is provided, or locked-by-default for interactive UI unlock.
func runServe(cmd *cobra.Command, args []string) {
	cfg := config.LoadConfig()
	if serveAddr != "" {
		cfg.ServeAddr = serveAddr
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

	var initialKey []byte
	if key, err := loadVaultKey(cfg); err == nil {
		initialKey = key
		slog.Info("Vault server starting unlocked from configured key/env")
	} else {
		slog.Info("Vault server starting in LOCKED mode (unlock via Browser UI)", "keyfile", cfg.VaultKeyfilePath)
	}

	srv := server.NewSessionServer(cfg, provider, pool, initialKey)
	clear(initialKey)

	if err := srv.ListenAndServe(ctx); err != nil {
		slog.Error("Vault server stopped with error", "error", err)
		os.Exit(1)
	}
}
