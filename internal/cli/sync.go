package cli

import (
	"context"
	"fmt"
	"log/slog"
	"os"

	"github.com/spf13/cobra"
	"github.com/zkvault/vault/internal/config"
	"github.com/zkvault/vault/internal/crypto"
	"github.com/zkvault/vault/internal/engine"
	truesync "github.com/zkvault/vault/internal/sync"
)

// init binds cloud sync handlers to their registered Cobra commands.
func init() {
	pushCmd.Run = runPush
	pullCmd.Run = runPull
	lsCmd.Run = runList
}

// loadVaultKey parses VAULT_RECOVERY_CODE and applies the optional personal pepper.
func loadVaultKey(cfg *config.Config) ([]byte, error) {
	recoveryCode := os.Getenv("VAULT_RECOVERY_CODE")
	if recoveryCode == "" {
		return nil, fmt.Errorf("VAULT_RECOVERY_CODE environment variable not set")
	}
	masterKey, err := crypto.ParseRecoveryCode(recoveryCode)
	if err != nil {
		return nil, fmt.Errorf("invalid recovery code: %w", err)
	}
	return masterKey.DeriveVaultKey(cfg.PersonalPepper), nil
}

// runPush encrypts changed files in the target directory and uploads them to storage.
func runPush(cmd *cobra.Command, args []string) {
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

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	provider, err := truesync.NewProvider(ctx, cfg)
	if err != nil {
		slog.Error("Failed to initialize storage provider", "provider", cfg.StorageProvider, "error", err)
		os.Exit(1)
	}

	pool := engine.NewPool(cfg.MaxWorkers)
	pool.Start(ctx)
	defer pool.Close()

	syncer := truesync.NewSyncer(cfg, provider, vaultKey, pool)
	stats, err := syncer.Push(ctx, targetDir)
	if err != nil {
		slog.Error("Push failed", "dir", targetDir, "error", err)
		os.Exit(1)
	}

	slog.Info("Push complete", "provider", cfg.StorageProvider, "uploaded", stats.Uploaded, "skipped", stats.Skipped)
}

// runPull downloads all encrypted .zkv objects from storage and decrypts them locally.
func runPull(cmd *cobra.Command, args []string) {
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

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	provider, err := truesync.NewProvider(ctx, cfg)
	if err != nil {
		slog.Error("Failed to initialize storage provider", "provider", cfg.StorageProvider, "error", err)
		os.Exit(1)
	}

	pool := engine.NewPool(cfg.MaxWorkers)
	pool.Start(ctx)
	defer pool.Close()

	syncer := truesync.NewSyncer(cfg, provider, vaultKey, pool)
	stats, err := syncer.Pull(ctx, targetDir)
	if err != nil {
		slog.Error("Pull failed", "dir", targetDir, "error", err)
		os.Exit(1)
	}

	slog.Info("Pull complete", "provider", cfg.StorageProvider, "downloaded", stats.Downloaded)
}

// runList displays all encrypted object keys currently stored in the backend.
func runList(cmd *cobra.Command, args []string) {
	cfg := config.LoadConfig()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	provider, err := truesync.NewProvider(ctx, cfg)
	if err != nil {
		slog.Error("Failed to initialize storage provider", "provider", cfg.StorageProvider, "error", err)
		os.Exit(1)
	}

	items, err := truesync.ListRemote(ctx, provider)
	if err != nil {
		slog.Error("Failed to list remote objects", "error", err)
		os.Exit(1)
	}

	if len(items) == 0 {
		fmt.Println("Remote vault is empty.")
		return
	}
	for _, item := range items {
		fmt.Printf("%10d  %s\n", item.Size, item.Key)
	}
}
