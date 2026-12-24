package cli

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/zkvault/vault/internal/config"
	"github.com/zkvault/vault/internal/crypto"
	"github.com/zkvault/vault/internal/crypto/v1"
	"github.com/zkvault/vault/internal/engine"
)

// init binds execution handlers to the registered CLI commands.
func init() {
	lockCmd.Run = runLock
	unlockCmd.Run = runUnlock
	verifyCmd.Run = runVerify
	benchmarkCmd.Run = runBenchmark
}

// runVerify checks SHA-256 parity between an original and decrypted file.
func runVerify(cmd *cobra.Command, args []string) {
	match, err := engine.VerifyIntegrity(args[0], args[1])
	if err != nil {
		slog.Error("Verification error", "error", err)
		return
	}
	if match {
		fmt.Println("Verification SUCCESS: Files are identical.")
	} else {
		fmt.Println("Verification FAILURE: Files differ!")
		os.Exit(1)
	}
}

// runBenchmark runs the multi-core throughput benchmark placeholder.
func runBenchmark(cmd *cobra.Command, args []string) {
	slog.Info("Starting benchmark...")
}

// runLock encrypts a standalone input file into an authenticated .zkv file.
func runLock(cmd *cobra.Command, args []string) {
	cfg := config.LoadConfig()
	inputPath := args[0]
	outputPath := inputPath + ".zkv"

	// 1. Load Master Key from environment
	recoveryCode := os.Getenv("VAULT_RECOVERY_CODE")
	if recoveryCode == "" {
		slog.Error("VAULT_RECOVERY_CODE environment variable not set")
		return
	}
	masterKey, err := crypto.ParseRecoveryCode(recoveryCode)
	if err != nil {
		slog.Error("Invalid recovery code", "error", err)
		return
	}
	vaultKey := masterKey.DeriveVaultKey(cfg.PersonalPepper)

	// 2. Open source and destination files
	inFile, err := os.Open(inputPath)
	if err != nil {
		slog.Error("Failed to open input file", "error", err)
		return
	}
	defer inFile.Close()

	stat, _ := inFile.Stat()

	outFile, err := os.Create(outputPath)
	if err != nil {
		slog.Error("Failed to create output file", "error", err)
		return
	}
	defer outFile.Close()

	// 3. Initialize worker pool
	pool := engine.NewPool(cfg.MaxWorkers)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pool.Start(ctx)
	defer pool.Close()

	// 4. Select chunk size and encrypt stream
	chunkSize := cfg.ChunkSizeSmall
	if uint64(stat.Size()) > cfg.LargeFileThreshold {
		chunkSize = cfg.ChunkSizeLarge
	}

	slog.Info("Starting encryption", "file", inputPath, "size", stat.Size(), "chunkSize", chunkSize)
	err = v1.EncryptFile(ctx, vaultKey, inFile, outFile, stat.Size(), chunkSize, cfg.DefaultCipherSuite, pool)
	if err != nil {
		slog.Error("Encryption failed", "error", err)
		os.Remove(outputPath)
		return
	}

	// 5. Optionally delete the original plaintext file once encryption succeeds
	if removeSource {
		inFile.Close()
		outFile.Close()
		if err := os.Remove(inputPath); err != nil {
			slog.Error("Failed to remove original file", "file", inputPath, "error", err)
		} else {
			slog.Info("Removed original plaintext file", "file", inputPath)
		}
	}

	slog.Info("Encryption complete", "output", outputPath)
}

// runUnlock decrypts a standalone .zkv file back to its original plaintext.
func runUnlock(cmd *cobra.Command, args []string) {
	cfg := config.LoadConfig()
	inputPath := args[0]
	outputPath := strings.TrimSuffix(inputPath, ".zkv")
	if outputPath == inputPath {
		outputPath = inputPath + ".dec"
	}

	// 1. Load Master Key from environment
	recoveryCode := os.Getenv("VAULT_RECOVERY_CODE")
	if recoveryCode == "" {
		slog.Error("VAULT_RECOVERY_CODE environment variable not set")
		return
	}
	masterKey, err := crypto.ParseRecoveryCode(recoveryCode)
	if err != nil {
		slog.Error("Invalid recovery code", "error", err)
		return
	}
	vaultKey := masterKey.DeriveVaultKey(cfg.PersonalPepper)

	// 2. Open encrypted source and plaintext output files
	inFile, err := os.Open(inputPath)
	if err != nil {
		slog.Error("Failed to open input file", "error", err)
		return
	}
	defer inFile.Close()

	outFile, err := os.Create(outputPath)
	if err != nil {
		slog.Error("Failed to create output file", "error", err)
		return
	}
	defer outFile.Close()

	// 3. Initialize worker pool and decrypt stream
	pool := engine.NewPool(cfg.MaxWorkers)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pool.Start(ctx)
	defer pool.Close()

	slog.Info("Starting decryption", "file", inputPath)
	err = v1.DecryptFile(ctx, vaultKey, inFile, outFile, pool)
	if err != nil {
		slog.Error("Decryption failed", "error", err)
		os.Remove(outputPath)
		return
	}

	// 4. Optionally delete the encrypted .zkv file once decryption succeeds
	if removeSource {
		inFile.Close()
		outFile.Close()
		if err := os.Remove(inputPath); err != nil {
			slog.Error("Failed to remove encrypted file", "file", inputPath, "error", err)
		} else {
			slog.Info("Removed encrypted file", "file", inputPath)
		}
	}

	slog.Info("Decryption complete", "output", outputPath)
}
