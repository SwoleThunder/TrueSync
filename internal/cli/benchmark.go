package cli

import (
	"context"
	"fmt"
	"log/slog"
	"os"

	"github.com/spf13/cobra"
	"github.com/zkvault/vault/internal/benchmark"
	"github.com/zkvault/vault/internal/config"
)

// init binds the multi-core benchmark handler to benchmarkCmd.
func init() {
	benchmarkCmd.Run = runBenchmark
}

// runBenchmark invokes the shared benchmark package and prints a formatted CLI report.
func runBenchmark(cmd *cobra.Command, args []string) {
	cfg := config.LoadConfig()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	report, err := benchmark.Run(ctx, cfg, benchmarkSizeMB)
	if err != nil {
		slog.Error("Benchmark failed", "error", err)
		os.Exit(1)
	}

	fmt.Printf("%s ZKV1 Multi-Core Benchmark | Payload: %d MiB | Workers: %d | Chunk: %d MiB\n",
		cfg.AppTitle, report.PayloadMB, report.Workers, report.ChunkMB)
	fmt.Println("--------------------------------------------------------------------------------")
	fmt.Printf("%-22s  %14s  %14s  %14s\n", "CIPHER SUITE", "ENCRYPT (MB/s)", "DECRYPT (MB/s)", "TOTAL TIME")
	fmt.Println("--------------------------------------------------------------------------------")
	for _, r := range report.Results {
		fmt.Printf("%-22s  %14.1f  %14.1f  %12dms\n", r.Suite, r.EncryptMBs, r.DecryptMBs, r.TotalMS)
	}
}
