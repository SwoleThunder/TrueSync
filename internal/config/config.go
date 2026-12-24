package config

import (
	"log/slog"
	"os"
	"strconv"

	"github.com/joho/godotenv"
)

var (
	// Version is set via -ldflags.
	Version = "dev"
)

// Config holds all runtime settings loaded from environment variables.
type Config struct {
	AppName             string
	AppTitle            string
	PersonalPepper      string
	DefaultCipherSuite  byte
	MaxWorkers          int
	ChunkSizeSmall      uint32
	ChunkSizeLarge      uint32
	LargeFileThreshold  uint64
	VaultStoragePath    string
	VaultTempPath       string
	VaultSyncPath       string
	VaultManifestKey    string
	SyncPollIntervalSec int
	SyncDebounceSec     int
	SyncRemotePollSec   int
	BenchmarkSizeMB     int
	StorageProvider     string
	S3Endpoint          string
	S3Bucket            string
	S3Region            string
	S3AccessKey         string
	S3SecretKey         string
	S3UseSSL            bool
	LogLevel            string
	LogFormat           string
}

// LoadConfig loads optional .env overrides and populates Config with safe defaults.
func LoadConfig() *Config {
	_ = godotenv.Load() // Optional: load from .env if exists

	return &Config{
		AppName:             getEnv("APP_NAME", "vault"),
		AppTitle:            getEnv("APP_TITLE", "Zero-Knowledge Vault"),
		PersonalPepper:      os.Getenv("APP_PERSONAL_PEPPER"),
		DefaultCipherSuite:  byte(getEnvInt("DEFAULT_CIPHER_SUITE", 1)),
		MaxWorkers:          getEnvInt("MAX_WORKERS", 0),
		ChunkSizeSmall:      uint32(getEnvInt("CHUNK_SIZE_SMALL", 4194304)),
		ChunkSizeLarge:      uint32(getEnvInt("CHUNK_SIZE_LARGE", 16777216)),
		LargeFileThreshold:  uint64(getEnvInt64("LARGE_FILE_THRESHOLD", 104857600)),
		VaultStoragePath:    getEnv("VAULT_STORAGE_PATH", "./storage/vault"),
		VaultTempPath:       getEnv("VAULT_TEMP_PATH", "./storage/temp"),
		VaultSyncPath:       getEnv("VAULT_SYNC_PATH", "./sync"),
		VaultManifestKey:    getEnv("VAULT_MANIFEST_KEY", "manifest.zkv"),
		SyncPollIntervalSec: getEnvInt("SYNC_POLL_INTERVAL_SEC", 2),
		SyncDebounceSec:     getEnvInt("SYNC_DEBOUNCE_SEC", 3),
		SyncRemotePollSec:   getEnvInt("SYNC_REMOTE_POLL_SEC", 15),
		BenchmarkSizeMB:     getEnvInt("BENCHMARK_SIZE_MB", 64),
		StorageProvider:     getEnv("STORAGE_PROVIDER", "local"),
		S3Endpoint:          getEnv("S3_ENDPOINT", ""),
		S3Bucket:            getEnv("S3_BUCKET", ""),
		S3Region:            getEnv("S3_REGION", "us-east-1"),
		S3AccessKey:         getEnv("S3_ACCESS_KEY", ""),
		S3SecretKey:         getEnv("S3_SECRET_KEY", ""),
		S3UseSSL:            getEnvBool("S3_USE_SSL", true),
		LogLevel:            getEnv("LOG_LEVEL", "info"),
		LogFormat:           getEnv("LOG_FORMAT", "json"),
	}
}

// getEnv returns the environment variable value or fallback if unset.
func getEnv(key, fallback string) string {
	if value, ok := os.LookupEnv(key); ok {
		return value
	}
	return fallback
}

// getEnvInt parses an integer environment variable with fallback on error.
func getEnvInt(key string, fallback int) int {
	strValue := getEnv(key, "")
	if strValue == "" {
		return fallback
	}
	value, err := strconv.Atoi(strValue)
	if err != nil {
		slog.Warn("Invalid integer for env var, using fallback", "key", key, "value", strValue, "fallback", fallback)
		return fallback
	}
	return value
}

// getEnvInt64 parses an int64 environment variable with fallback on error.
func getEnvInt64(key string, fallback int64) int64 {
	strValue := getEnv(key, "")
	if strValue == "" {
		return fallback
	}
	value, err := strconv.ParseInt(strValue, 10, 64)
	if err != nil {
		slog.Warn("Invalid int64 for env var, using fallback", "key", key, "value", strValue, "fallback", fallback)
		return fallback
	}
	return value
}

// getEnvBool parses a boolean environment variable with fallback on error.
func getEnvBool(key string, fallback bool) bool {
	strValue := getEnv(key, "")
	if strValue == "" {
		return fallback
	}
	value, err := strconv.ParseBool(strValue)
	if err != nil {
		slog.Warn("Invalid bool for env var, using fallback", "key", key, "value", strValue, "fallback", fallback)
		return fallback
	}
	return value
}
