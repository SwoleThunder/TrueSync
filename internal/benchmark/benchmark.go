package benchmark

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"runtime"
	"time"

	"github.com/zkvault/vault/internal/config"
	"github.com/zkvault/vault/internal/crypto"
	"github.com/zkvault/vault/internal/crypto/v1"
	"github.com/zkvault/vault/internal/engine"
)

// SuiteResult holds encrypt/decrypt throughput metrics for one ZKV1 cipher suite.
type SuiteResult struct {
	Suite      string  `json:"suite"`
	EncryptMBs float64 `json:"encrypt_mbs"`
	DecryptMBs float64 `json:"decrypt_mbs"`
	TotalMS    int64   `json:"total_ms"`
}

// Report captures the parameters and results of a multi-core ZKV1 benchmark run.
type Report struct {
	PayloadMB int           `json:"payload_mb"`
	Workers   int           `json:"workers"`
	ChunkMB   int           `json:"chunk_mb"`
	Results   []SuiteResult `json:"results"`
}

// Run executes the multi-core ZKV1 encrypt/decrypt benchmark shared by both CLI and Web UI.
func Run(ctx context.Context, cfg *config.Config, sizeMB int) (Report, error) {
	if sizeMB <= 0 {
		sizeMB = cfg.BenchmarkSizeMB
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
		return Report{}, fmt.Errorf("failed to generate benchmark payload: %w", err)
	}

	masterKey, err := crypto.GenerateMasterKey()
	if err != nil {
		return Report{}, fmt.Errorf("failed to generate benchmark key: %w", err)
	}
	vaultKey := masterKey.DeriveVaultKey(cfg.PersonalPepper)

	chunkSize := cfg.ChunkSizeSmall
	if uint64(payloadBytes) > cfg.LargeFileThreshold {
		chunkSize = cfg.ChunkSizeLarge
	}
	if chunkSize == 0 {
		chunkSize = 4 * 1024 * 1024
	}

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

	report := Report{
		PayloadMB: sizeMB,
		Workers:   workers,
		ChunkMB:   int(chunkSize / (1024 * 1024)),
		Results:   make([]SuiteResult, 0, len(suites)),
	}

	mb := float64(payloadBytes) / (1024.0 * 1024.0)
	for _, suite := range suites {
		var encBuf bytes.Buffer
		encBuf.Grow(int(payloadBytes) + 1024*1024)

		encStart := time.Now()
		if err := v1.EncryptFile(ctx, vaultKey, bytes.NewReader(payload), &encBuf, payloadBytes, chunkSize, suite.id, pool); err != nil {
			return Report{}, fmt.Errorf("benchmark encrypt (%s) failed: %w", suite.name, err)
		}
		encDur := time.Since(encStart)

		decStart := time.Now()
		if err := v1.DecryptFile(ctx, vaultKey, bytes.NewReader(encBuf.Bytes()), io.Discard, pool); err != nil {
			return Report{}, fmt.Errorf("benchmark decrypt (%s) failed: %w", suite.name, err)
		}
		decDur := time.Since(decStart)

		report.Results = append(report.Results, SuiteResult{
			Suite:      suite.name,
			EncryptMBs: mb / encDur.Seconds(),
			DecryptMBs: mb / decDur.Seconds(),
			TotalMS:    (encDur + decDur).Milliseconds(),
		})
	}

	return report, nil
}
