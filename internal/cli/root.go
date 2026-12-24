package cli

import (
	"fmt"
	"log/slog"
	"os"

	"github.com/spf13/cobra"
	"github.com/zkvault/vault/internal/config"
	"github.com/zkvault/vault/internal/crypto"
)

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

// init registers all Phase 1 CLI subcommands.
func init() {
	rootCmd.AddCommand(initCmd)
	rootCmd.AddCommand(lockCmd)
	rootCmd.AddCommand(unlockCmd)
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
