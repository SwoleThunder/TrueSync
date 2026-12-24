package cli

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"

	"github.com/spf13/cobra"
	"github.com/zkvault/vault/internal/config"
	"github.com/zkvault/vault/internal/crypto"
	"github.com/zkvault/vault/internal/engine"
	truesync "github.com/zkvault/vault/internal/sync"
)

// init binds cloud sync and streaming handlers to their registered Cobra commands.
func init() {
	syncCmd.Run = runSync
	pushCmd.Run = runPush
	pullCmd.Run = runPull
	lsCmd.Run = runList
	catCmd.Run = runCat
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

// runCat streams a decrypted file or exact byte range straight to stdout without disk plaintext.
func runCat(cmd *cobra.Command, args []string) {
	cfg := config.LoadConfig()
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
	rr, _, err := syncer.OpenPathRangeReader(ctx, args[0])
	if err != nil {
		slog.Error("Failed to open remote vault file", "path", args[0], "error", err)
		os.Exit(1)
	}
	defer rr.Close()

	_, err = rr.WriteRange(catOffset, catLength, os.Stdout)
	if err != nil && err != io.EOF {
		slog.Error("Failed streaming decrypted range", "path", args[0], "error", err)
		os.Exit(1)
	}
}

func runSync(cmd *cobra.Command, args []string) {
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
	stats, err := syncer.Sync(ctx, targetDir)
	if err != nil {
		slog.Error("Sync failed", "dir", targetDir, "error", err)
		os.Exit(1)
	}

	slog.Info("Sync complete",
		"provider", cfg.StorageProvider,
		"uploaded", stats.Uploaded,
		"downloaded", stats.Downloaded,
		"deleted", stats.Deleted,
		"localDeleted", stats.LocalDeleted,
		"conflicts", stats.Conflicts,
		"skipped", stats.Skipped,
	)
}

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

	slog.Info("Push complete",
		"provider", cfg.StorageProvider,
		"uploaded", stats.Uploaded,
		"deleted", stats.Deleted,
		"skipped", stats.Skipped,
	)
}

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

	slog.Info("Pull complete",
		"provider", cfg.StorageProvider,
		"downloaded", stats.Downloaded,
		"skipped", stats.Skipped,
	)
}

func runList(cmd *cobra.Command, args []string) {
	cfg := config.LoadConfig()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	provider, err := truesync.NewProvider(ctx, cfg)
	if err != nil {
		slog.Error("Failed to initialize storage provider", "provider", cfg.StorageProvider, "error", err)
		os.Exit(1)
	}

	if !lsRaw && os.Getenv("VAULT_RECOVERY_CODE") != "" {
		vaultKey, err := loadVaultKey(cfg)
		if err != nil {
			slog.Error("Key loading failed", "error", err)
			os.Exit(1)
		}

		pool := engine.NewPool(cfg.MaxWorkers)
		pool.Start(ctx)
		defer pool.Close()

		syncer := truesync.NewSyncer(cfg, provider, vaultKey, pool)
		entries, hasManifest, err := syncer.ListDecrypted(ctx)
		if err != nil {
			slog.Error("Failed to decrypt remote manifest", "error", err)
			os.Exit(1)
		}
		if hasManifest {
			if len(entries) == 0 {
				fmt.Println("Vault manifest is empty.")
				return
			}
			fmt.Printf("%10s  %-40s  %s\n", "SIZE", "OPAQUE OBJECT", "PATH")
			for _, e := range entries {
				fmt.Printf("%10d  %-40s  %s\n", e.Size, e.ObjectKey, e.Path)
			}
			return
		}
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
