package cli

import (
	"context"
	"fmt"
	"log/slog"
	"os"

	"github.com/spf13/cobra"
)

func init() {
	rootCmd.AddCommand(statusCmd)
}

var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show encrypted manifest revision, last writer, and vault inventory",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		ctx := context.Background()
		syncer, cleanup := openCLISyncer(ctx)
		defer cleanup()

		st, err := syncer.Status(ctx)
		if err != nil {
			slog.Error("Failed to read vault status", "error", err)
			os.Exit(1)
		}

		writer := st.WriterID
		if writer == "" {
			writer = "(none)"
		}
		updated := "(never)"
		if !st.UpdatedAt.IsZero() {
			updated = st.UpdatedAt.Format("2006-01-02 15:04:05 UTC")
		}

		fmt.Printf("Manifest present : %v\n", st.ManifestPresent)
		fmt.Printf("Revision         : %d\n", st.Revision)
		fmt.Printf("Last writer      : %s\n", writer)
		fmt.Printf("Last updated     : %s\n", updated)
		fmt.Printf("Active files     : %d (%d bytes)\n", st.ActiveFiles, st.TotalPlainBytes)
		fmt.Printf("Directories      : %d\n", st.Directories)
		fmt.Printf("Favorites        : %d\n", st.Favorites)
		fmt.Printf("Archived versions: %d\n", st.ArchivedVersions)
		fmt.Printf("Trash items      : %d\n", st.TrashItems)
	},
}
