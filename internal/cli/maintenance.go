package cli

import (
	"context"
	"fmt"
	"log/slog"
	"os"

	"github.com/spf13/cobra"
	"github.com/zkvault/vault/internal/config"
	"github.com/zkvault/vault/internal/engine"
	truesync "github.com/zkvault/vault/internal/sync"
)

var gcApply bool

func init() {
	gcCmd.Flags().BoolVar(&gcApply, "apply", false, "Permanently delete orphaned objects (default is dry-run)")

	trashCmd.AddCommand(trashRestoreCmd)
	trashCmd.AddCommand(trashPurgeCmd)
	trashCmd.AddCommand(trashEmptyCmd)

	rootCmd.AddCommand(trashCmd)
	rootCmd.AddCommand(historyCmd)
	rootCmd.AddCommand(restoreCmd)
	rootCmd.AddCommand(doctorCmd)
	rootCmd.AddCommand(gcCmd)
}

func openCLISyncer(ctx context.Context) (*truesync.Syncer, func()) {
	cfg := config.LoadConfig()
	vaultKey, err := loadVaultKey(cfg)
	if err != nil {
		slog.Error("Key loading failed", "error", err)
		os.Exit(1)
	}
	provider, err := truesync.NewProvider(ctx, cfg)
	if err != nil {
		slog.Error("Failed to initialize storage provider", "provider", cfg.StorageProvider, "error", err)
		os.Exit(1)
	}
	pool := engine.NewPool(cfg.MaxWorkers)
	pool.Start(ctx)
	return truesync.NewSyncer(cfg, provider, vaultKey, pool), pool.Close
}

var trashCmd = &cobra.Command{
	Use:   "trash",
	Short: "List or manage soft-deleted files in encrypted Trash",
	Run: func(cmd *cobra.Command, args []string) {
		ctx := context.Background()
		syncer, cleanup := openCLISyncer(ctx)
		defer cleanup()

		items, err := syncer.ListTrash(ctx)
		if err != nil {
			slog.Error("Failed to list trash", "error", err)
			os.Exit(1)
		}
		if len(items) == 0 {
			fmt.Println("Trash is empty.")
			return
		}
		fmt.Printf("%-14s  %10s  %-22s  %s\n", "ID", "SIZE", "DELETED AT", "ORIGINAL PATH")
		for _, t := range items {
			fmt.Printf("%-14s  %10d  %-22s  %s\n", t.ID, t.Entry.Size, t.DeletedAt.Format("2006-01-02 15:04:05"), t.OriginalPath)
		}
	},
}

var trashRestoreCmd = &cobra.Command{
	Use:   "restore [id-or-path]",
	Short: "Restore a soft-deleted file from Trash",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		ctx := context.Background()
		syncer, cleanup := openCLISyncer(ctx)
		defer cleanup()

		restoredPath, err := syncer.RestoreTrash(ctx, args[0])
		if err != nil {
			slog.Error("Failed to restore from trash", "target", args[0], "error", err)
			os.Exit(1)
		}
		fmt.Printf("Restored: %s\n", restoredPath)
	},
}

var trashPurgeCmd = &cobra.Command{
	Use:   "purge [id]",
	Short: "Permanently delete a single item from Trash",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		ctx := context.Background()
		syncer, cleanup := openCLISyncer(ctx)
		defer cleanup()

		if err := syncer.PurgeTrash(ctx, args[0]); err != nil {
			slog.Error("Failed to purge trash item", "id", args[0], "error", err)
			os.Exit(1)
		}
		fmt.Printf("Permanently purged trash item %s\n", args[0])
	},
}

var trashEmptyCmd = &cobra.Command{
	Use:   "empty",
	Short: "Permanently purge all items in Trash",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		ctx := context.Background()
		syncer, cleanup := openCLISyncer(ctx)
		defer cleanup()

		count, err := syncer.EmptyTrash(ctx)
		if err != nil {
			slog.Error("Failed to empty trash", "error", err)
			os.Exit(1)
		}
		fmt.Printf("Emptied trash (%d item(s) permanently removed).\n", count)
	},
}

var historyCmd = &cobra.Command{
	Use:   "history [vault-path]",
	Short: "List archived versions of a vault file",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		ctx := context.Background()
		syncer, cleanup := openCLISyncer(ctx)
		defer cleanup()

		versions, err := syncer.ListVersions(ctx, args[0])
		if err != nil {
			slog.Error("Failed to list versions", "path", args[0], "error", err)
			os.Exit(1)
		}
		if len(versions) == 0 {
			fmt.Println("No archived versions for this file.")
			return
		}
		fmt.Printf("%-40s  %10s  %s\n", "OBJECT KEY", "SIZE", "ARCHIVED AT")
		for _, v := range versions {
			fmt.Printf("%-40s  %10d  %s\n", v.ObjectKey, v.Size, v.ArchivedAt.Format("2006-01-02 15:04:05"))
		}
	},
}

var restoreCmd = &cobra.Command{
	Use:   "restore [vault-path] [object-key-prefix]",
	Short: "Restore an archived version of a file by object key",
	Args:  cobra.ExactArgs(2),
	Run: func(cmd *cobra.Command, args []string) {
		ctx := context.Background()
		syncer, cleanup := openCLISyncer(ctx)
		defer cleanup()

		if err := syncer.RestoreVersion(ctx, args[0], args[1]); err != nil {
			slog.Error("Failed to restore version", "path", args[0], "version", args[1], "error", err)
			os.Exit(1)
		}
		fmt.Printf("Restored %s to version %s\n", args[0], args[1])
	},
}

var doctorCmd = &cobra.Command{
	Use:   "doctor",
	Short: "Audit manifest integrity, verify ZKV1 object headers, and detect orphans",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		ctx := context.Background()
		syncer, cleanup := openCLISyncer(ctx)
		defer cleanup()

		rep, err := syncer.Doctor(ctx)
		if err != nil {
			slog.Error("Doctor audit failed", "error", err)
			os.Exit(1)
		}

		fmt.Printf("Manifest present : %v\n", rep.ManifestPresent)
		fmt.Printf("Active files     : %d\n", rep.ActiveFiles)
		fmt.Printf("Archived versions: %d\n", rep.ArchivedVersions)
		fmt.Printf("Trash items      : %d\n", rep.TrashItems)
		fmt.Printf("Healthy ZKV1 objs: %d (of %d remote objects)\n", rep.HealthyObjects, rep.TotalRemoteObjects)
		fmt.Printf("Missing objects  : %d\n", len(rep.MissingObjects))
		fmt.Printf("Corrupt objects  : %d\n", len(rep.CorruptObjects))
		fmt.Printf("Orphan objects   : %d\n", len(rep.OrphanObjects))
		for _, k := range rep.MissingObjects {
			fmt.Printf("  [MISSING] %s\n", k)
		}
		for _, k := range rep.CorruptObjects {
			fmt.Printf("  [CORRUPT] %s\n", k)
		}
		for _, k := range rep.OrphanObjects {
			fmt.Printf("  [ORPHAN]  %s\n", k)
		}
		if len(rep.MissingObjects) > 0 || len(rep.CorruptObjects) > 0 {
			os.Exit(1)
		}
	},
}

var gcCmd = &cobra.Command{
	Use:   "gc",
	Short: "Find or prune orphaned remote objects not referenced by manifest.zkv",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		ctx := context.Background()
		syncer, cleanup := openCLISyncer(ctx)
		defer cleanup()

		res, err := syncer.GC(ctx, !gcApply)
		if err != nil {
			slog.Error("GC failed", "error", err)
			os.Exit(1)
		}
		mode := "DRY-RUN (re-run with --apply to delete)"
		if !res.DryRun {
			mode = "APPLIED"
		}
		fmt.Printf("GC %s | Orphans: %d | Reclaimable: %d bytes\n", mode, res.OrphanCount, res.ReclaimedBytes)
		for _, k := range res.OrphanKeys {
			fmt.Printf("  %s\n", k)
		}
	},
}
