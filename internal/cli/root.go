package cli

import (
	"fmt"
	"log/slog"
	"os"

	"github.com/spf13/cobra"
	"github.com/zkvault/vault/internal/config"
	"github.com/zkvault/vault/internal/crypto"
)

var (
	removeSource    bool
	lsRaw           bool
	benchmarkSizeMB int
	serveAddr       string
	catOffset       int64
	catLength       int64
)

var rootCmd = &cobra.Command{
	Use:   "vault",
	Short: "Zero-Knowledge Vault CLI",
	Long:  `A lightweight, ultra-fast, zero-knowledge client-side encryption platform.`,
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}

func init() {
	lockCmd.Flags().BoolVar(&removeSource, "remove", false, "Remove the original plaintext file after successful encryption")
	unlockCmd.Flags().BoolVar(&removeSource, "remove", false, "Remove the encrypted .zkv file after successful decryption")
	lsCmd.Flags().BoolVar(&lsRaw, "raw", false, "Show raw opaque remote object keys without decrypting manifest.zkv")
	benchmarkCmd.Flags().IntVar(&benchmarkSizeMB, "size-mb", 0, "Payload size in MiB for benchmark runs (defaults to BENCHMARK_SIZE_MB)")
	serveCmd.Flags().StringVar(&serveAddr, "addr", "", "Bind address for WebDAV and Browser UI (defaults to SERVE_ADDR)")
	catCmd.Flags().Int64Var(&catOffset, "offset", 0, "Plaintext byte offset to start random-access decryption from")
	catCmd.Flags().Int64Var(&catLength, "length", -1, "Number of decrypted bytes to stream (-1 = until EOF)")

	rootCmd.AddCommand(initCmd)
	rootCmd.AddCommand(lockCmd)
	rootCmd.AddCommand(unlockCmd)
	rootCmd.AddCommand(syncCmd)
	rootCmd.AddCommand(pushCmd)
	rootCmd.AddCommand(pullCmd)
	rootCmd.AddCommand(watchCmd)
	rootCmd.AddCommand(serveCmd)
	rootCmd.AddCommand(catCmd)
	rootCmd.AddCommand(lsCmd)
	rootCmd.AddCommand(verifyCmd)
	rootCmd.AddCommand(benchmarkCmd)
}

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
		slog.Info("Vault initialized successfully")
	},
}

var lockCmd = &cobra.Command{Use: "lock [file]", Short: "Encrypt a file into a .zkv vault file", Args: cobra.ExactArgs(1)}
var unlockCmd = &cobra.Command{Use: "unlock [file]", Short: "Decrypt a .zkv vault file", Args: cobra.ExactArgs(1)}
var syncCmd = &cobra.Command{Use: "sync [dir]", Short: "Bidirectionally sync local and remote vault files with conflict preservation", Args: cobra.MaximumNArgs(1)}
var pushCmd = &cobra.Command{Use: "push [dir]", Short: "Encrypt and sync local files and deletions to remote storage", Args: cobra.MaximumNArgs(1)}
var pullCmd = &cobra.Command{Use: "pull [dir]", Short: "Download and decrypt vault files from remote storage", Args: cobra.MaximumNArgs(1)}
var watchCmd = &cobra.Command{Use: "watch [dir]", Short: "Continuously watch a folder and bidirectionally sync encrypted changes", Args: cobra.MaximumNArgs(1)}
var serveCmd = &cobra.Command{Use: "serve", Short: "Serve the zero-knowledge WebDAV drive and Browser Vault UI", Args: cobra.NoArgs}
var catCmd = &cobra.Command{Use: "cat [vault-path]", Short: "Stream a decrypted remote vault file (or byte range) directly to stdout", Args: cobra.ExactArgs(1)}
var lsCmd = &cobra.Command{Use: "ls", Short: "List files stored in the remote vault", Args: cobra.NoArgs}
var verifyCmd = &cobra.Command{Use: "verify [original] [decrypted]", Short: "Verify byte-for-byte integrity between two files", Args: cobra.ExactArgs(2)}
var benchmarkCmd = &cobra.Command{Use: "benchmark", Short: "Run multi-core encryption and decryption throughput benchmarks", Args: cobra.NoArgs}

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
