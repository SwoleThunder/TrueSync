package config

import (
	"log/slog"
	"os"
	"strconv"

	"github.com/joho/godotenv"
)

var (
	// Version is set via -ldflags
	Version = "dev"
)

type Config struct {
	AppName            string
	AppTitle          string
	PersonalPepper    string
	DefaultCipherSuite byte
	MaxWorkers         int
	ChunkSizeSmall     uint32
	ChunkSizeLarge     uint32
	LargeFileThreshold uint64
	VaultStoragePath   string
	VaultTempPath      string
	LogLevel           string
	LogFormat          string
}

func LoadConfig() *Config {
	_ = godotenv.Load() // Optional: load from .env if exists

	return &Config{
		AppName:            getEnv("APP_NAME", "vault"),
		AppTitle:          getEnv("APP_TITLE", "Zero-Knowledge Vault"),
		PersonalPepper:    os.Getenv("APP_PERSONAL_PEPPER"),
		DefaultCipherSuite: byte(getEnvInt("DEFAULT_CIPHER_SUITE", 1)),
		MaxWorkers:         getEnvInt("MAX_WORKERS", 0),
		ChunkSizeSmall:     uint32(getEnvInt("CHUNK_SIZE_SMALL", 4194304)),
		ChunkSizeLarge:     uint32(getEnvInt("CHUNK_SIZE_LARGE", 16777216)),
		LargeFileThreshold: uint64(getEnvInt64("LARGE_FILE_THRESHOLD", 104857600)),
		VaultStoragePath:   getEnv("VAULT_STORAGE_PATH", "./storage/vault"),
		VaultTempPath:      getEnv("VAULT_TEMP_PATH", "./storage/temp"),
		LogLevel:           getEnv("LOG_LEVEL", "info"),
		LogFormat:          getEnv("LOG_FORMAT", "json"),
	}
}

func getEnv(key, fallback string) string {
	if value, ok := os.LookupEnv(key); ok {
		return value
	}
	return fallback
}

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
