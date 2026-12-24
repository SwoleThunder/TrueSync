package cli

import (
	"fmt"
	"log/slog"
	"os"

	"github.com/spf13/cobra"
	"github.com/zkvault/vault/internal/config"
	"github.com/zkvault/vault/internal/crypto"
)

// removeSource toggles optional deletion of the input file after lock/unlock succeeds.
var removeSource bool

// rootCmd defines the top-level CLI entry point.
var rootCmd = &cobra.Command{
	Use:   "vault",
	Short: "Zero-Knowledge Vault CLI",
	Long:  `A lightweight, ultra-fast, zero-knowledge client-side encryption platform.`,
}

// Execute runs the root CLI command and exits non-zero on error.
func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}

// init registers all CLI subcommands and flags.
func init() {
	lockCmd.Flags().BoolVar(&removeSource, "remove", false, "Remove the original plaintext file after successful encryption")
	unlockCmd.Flags().BoolVar(&removeSource, "remove", false, "Remove the encrypted .zkv file after successful decryption")

	rootCmd.AddCommand(initCmd)
	rootCmd.AddCommand(lockCmd)
	rootCmd.AddCommand(unlockCmd)
	rootCmd.AddCommand(pushCmd)
	rootCmd.AddCommand(pullCmd)
	rootCmd.AddCommand(lsCmd)
	rootCmd.AddCommand(verifyCmd)
	rootCmd.AddCommand(benchmarkCmd)
}

// initCmd generates a new 256-bit Master Key and prints the offline recovery code.
var initCmd = &cobra.Command{
	Use:   "init",
	Short: "Initialize a new vault and generate a master key",
	Run: func(cmd *cobra.Command, args []string) {
		key, err := crypto.GenerateMasterKey()
		if err != nil {
			slog.Error("Failed to generate master key", "error", err)
			return
		}

		code := key.ToRecoveryCode()
		fmt.Println("!!! SAVE THIS RECOVERY CODE IN A SECURE OFFLINE LOCATION !!!")
		fmt.Println("Without this code, your data is permanently unrecoverable.")
		fmt.Println("")
		fmt.Printf("Recovery Code: %s\n", code)
		fmt.Println("")

		// In a real app, we might save an encrypted config file here
		slog.Info("Vault initialized successfully")
	},
}

// lockCmd encrypts a single standalone file into a .zkv container.
var lockCmd = &cobra.Command{
	Use:   "lock [file]",
	Short: "Encrypt a file into a .zkv vault file",
	Args:  cobra.ExactArgs(1),
}

// unlockCmd decrypts a standalone .zkv container back to plaintext.
var unlockCmd = &cobra.Command{
	Use:   "unlock [file]",
	Short: "Decrypt a .zkv vault file",
	Args:  cobra.ExactArgs(1),
}

// pushCmd encrypts and uploads changed files from a local folder to cloud/remote storage.
var pushCmd = &cobra.Command{
	Use:   "push [dir]",
	Short: "Encrypt and sync local files to the configured storage backend",
	Args:  cobra.MaximumNArgs(1),
}

// pullCmd downloads and decrypts all vault files from cloud/remote storage into a local folder.
var pullCmd = &cobra.Command{
	Use:   "pull [dir]",
	Short: "Download and decrypt vault files from the configured storage backend",
	Args:  cobra.MaximumNArgs(1),
}

// lsCmd lists encrypted objects stored in the configured storage backend.
var lsCmd = &cobra.Command{
	Use:   "ls",
	Short: "List encrypted objects stored in the remote vault",
	Args:  cobra.NoArgs,
}

// verifyCmd compares two files byte-for-byte via SHA-256.
var verifyCmd = &cobra.Command{
	Use:   "verify [original] [decrypted]",
	Short: "Verify byte-for-byte integrity between two files",
	Args:  cobra.ExactArgs(2),
}

// benchmarkCmd measures multi-core encryption throughput.
var benchmarkCmd = &cobra.Command{
	Use:   "benchmark",
	Short: "Run multi-core encryption benchmarks",
}

// SetupLogging configures the slog global logger based on config.
func SetupLogging(cfg *config.Config) {
	var level slog.Level
	switch cfg.LogLevel {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}

	var handler slog.Handler
	if cfg.LogFormat == "json" {
		handler = slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level})
	} else {
		handler = slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: level})
	}

	slog.SetDefault(slog.New(handler))
}
