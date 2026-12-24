package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime"
	"time"

	"github.com/spf13/cobra"
	"github.com/zkvault/vault/internal/config"
	"github.com/zkvault/vault/internal/crypto"
	"github.com/zkvault/vault/internal/crypto/v1"
	"github.com/zkvault/vault/internal/engine"
)

// init binds the real multi-core benchmark handler to benchmarkCmd.
func init() {
	benchmarkCmd.Run = runBenchmark
}

// runBenchmark measures multi-core ZKV1 encrypt and decrypt throughput across cipher suites.
func runBenchmark(cmd *cobra.Command, args []string) {
	cfg := config.LoadConfig()

	sizeMB := cfg.BenchmarkSizeMB
	if benchmarkSizeMB > 0 {
		sizeMB = benchmarkSizeMB
	}
	if sizeMB <= 0 {
		sizeMB = 64
	}

	workers := cfg.MaxWorkers
	if workers <= 0 {
		workers = runtime.NumCPU()
	}

	payloadBytes := int64(sizeMB) * 1024 * 1024
	payload := make([]byte, payloadBytes)
	if _, err := io.ReadFull(rand.Reader, payload); err != nil {
		slog.Error("Failed to generate benchmark payload", "error", err)
		os.Exit(1)
	}

	masterKey, err := crypto.GenerateMasterKey()
	if err != nil {
		slog.Error("Failed to generate benchmark key", "error", err)
		os.Exit(1)
	}
	vaultKey := masterKey.DeriveVaultKey(cfg.PersonalPepper)

	chunkSize := cfg.ChunkSizeSmall
	if uint64(payloadBytes) > cfg.LargeFileThreshold {
		chunkSize = cfg.ChunkSizeLarge
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pool := engine.NewPool(workers)
	pool.Start(ctx)
	defer pool.Close()

	suites := []struct {
		name string
		id   uint8
	}{
		{name: "0x01 AES-256-GCM", id: v1.CipherAESGCM},
		{name: "0x02 Dual-Cipher", id: v1.CipherDual},
	}

	fmt.Printf("TrueSync ZKV1 Multi-Core Benchmark | Payload: %d MiB | Workers: %d | Chunk: %d MiB\n",
		sizeMB, workers, chunkSize/(1024*1024))
	fmt.Println("--------------------------------------------------------------------------------")
	fmt.Printf("%-22s  %14s  %14s  %14s\n", "CIPHER SUITE", "ENCRYPT (MB/s)", "DECRYPT (MB/s)", "TOTAL TIME")
	fmt.Println("--------------------------------------------------------------------------------")

	for _, suite := range suites {
		var encBuf bytes.Buffer
		encBuf.Grow(int(payloadBytes) + 1024*1024)

		encStart := time.Now()
		if err := v1.EncryptFile(ctx, vaultKey, bytes.NewReader(payload), &encBuf, payloadBytes, chunkSize, suite.id, pool); err != nil {
			slog.Error("Benchmark encryption failed", "suite", suite.name, "error", err)
			os.Exit(1)
		}
		encDur := time.Since(encStart)

		decStart := time.Now()
		if err := v1.DecryptFile(ctx, vaultKey, bytes.NewReader(encBuf.Bytes()), io.Discard, pool); err != nil {
			slog.Error("Benchmark decryption failed", "suite", suite.name, "error", err)
			os.Exit(1)
		}
		decDur := time.Since(decStart)

		mb := float64(payloadBytes) / (1024.0 * 1024.0)
		encMBs := mb / encDur.Seconds()
		decMBs := mb / decDur.Seconds()
		fmt.Printf("%-22s  %14.1f  %14.1f  %14s\n", suite.name, encMBs, decMBs, (encDur + decDur).Round(time.Millisecond))
	}
}
