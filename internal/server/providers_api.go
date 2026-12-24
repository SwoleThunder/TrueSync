package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/zkvault/vault/internal/providers"
)

type providerPreset struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Provider        string `json:"provider"`
	EndpointExample string `json:"endpointExample"`
	RegionDefault   string `json:"regionDefault"`
	UseSSLDefault   bool   `json:"useSSLDefault"`
	Notes           string `json:"notes"`
}

var builtInProviderPresets = []providerPreset{
	{
		ID:              "rustfs",
		Name:            "Self-Hosted RustFS / MinIO",
		Provider:        "s3",
		EndpointExample: "s3:9000",
		RegionDefault:   "us-east-1",
		UseSSLDefault:   false,
		Notes:           "Local Docker or LAN/Tailscale S3 server with zero cloud fees.",
	},
	{
		ID:              "r2",
		Name:            "Cloudflare R2",
		Provider:        "s3",
		EndpointExample: "<account-id>.r2.cloudflarestorage.com",
		RegionDefault:   "auto",
		UseSSLDefault:   true,
		Notes:           "Zero egress fees — ideal for 4K/8K streaming and mobile auto-backup.",
	},
	{
		ID:              "b2",
		Name:            "Backblaze B2",
		Provider:        "s3",
		EndpointExample: "s3.us-west-004.backblazeb2.com",
		RegionDefault:   "us-west-004",
		UseSSLDefault:   true,
		Notes:           "Low-cost S3-compatible object storage with atomic conditional writes.",
	},
	{
		ID:              "s3",
		Name:            "Amazon S3",
		Provider:        "s3",
		EndpointExample: "s3.us-east-1.amazonaws.com",
		RegionDefault:   "us-east-1",
		UseSSLDefault:   true,
		Notes:           "Native If-Match conditional commits and global edge durability.",
	},
	{
		ID:              "wasabi",
		Name:            "Wasabi Hot Cloud Storage",
		Provider:        "s3",
		EndpointExample: "s3.us-east-1.wasabisys.com",
		RegionDefault:   "us-east-1",
		UseSSLDefault:   true,
		Notes:           "Flat-rate S3-compatible storage with no API request fees.",
	},
	{
		ID:              "local",
		Name:            "Local Filesystem",
		Provider:        "local",
		EndpointExample: "./storage/vault",
		RegionDefault:   "",
		UseSSLDefault:   false,
		Notes:           "Stores encrypted ZKV1 blobs directly on a local disk or NAS mount.",
	},
}

func (s *Server) registerProviderRoutes(mux *http.ServeMux) {
	vaultRoute := func(h http.HandlerFunc) http.Handler {
		return s.authMiddleware(s.requireUnlocked(h))
	}
	mux.Handle("/api/providers", vaultRoute(s.handleProvidersInfo))
	mux.Handle("/api/providers/test", vaultRoute(s.handleProvidersTest))
}

func maskSecretPreview(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if len(v) <= 4 {
		return "****"
	}
	return v[:4] + "••••"
}

func (s *Server) handleProvidersInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	_, supportsCAS := s.provider.(providers.ConditionalPutter)

	writeJSON(w, http.StatusOK, map[string]any{
		"active": map[string]any{
			"provider":         s.cfg.StorageProvider,
			"s3Endpoint":       s.cfg.S3Endpoint,
			"s3Bucket":         s.cfg.S3Bucket,
			"s3Region":         s.cfg.S3Region,
			"s3UseSSL":         s.cfg.S3UseSSL,
			"s3AccessKeyMask":  maskSecretPreview(s.cfg.S3AccessKey),
			"hasS3SecretKey":   s.cfg.S3SecretKey != "",
			"localStoragePath": s.cfg.VaultStoragePath,
			"manifestKey":      s.cfg.VaultManifestKey,
			"supportsCAS":      supportsCAS,
		},
		"presets": builtInProviderPresets,
	})
}

// handleProvidersTest performs a non-destructive read-only connectivity & latency check against
// either the active provider or user-supplied S3/local parameters.
func (s *Server) handleProvidersTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		UseCurrent  bool   `json:"useCurrent"`
		Provider    string `json:"provider"`
		Endpoint    string `json:"endpoint"`
		Bucket      string `json:"bucket"`
		Region      string `json:"region"`
		AccessKey   string `json:"accessKey"`
		SecretKey   string `json:"secretKey"`
		UseSSL      bool   `json:"useSSL"`
		LocalPath   string `json:"localPath"`
		ManifestKey string `json:"manifestKey"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	manifestKey := strings.TrimSpace(req.ManifestKey)
	if manifestKey == "" {
		manifestKey = s.cfg.VaultManifestKey
	}

	start := time.Now()

	// Default / current backend health check.
	if req.UseCurrent || (req.Provider == "" && req.Endpoint == "" && req.LocalPath == "") {
		if s.provider == nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "No active storage provider configured"})
			return
		}
		_, err := s.provider.Stat(ctx, manifestKey)
		latencyMs := time.Since(start).Milliseconds()

		manifestExists := err == nil
		if err != nil && !isNotFoundProviderErr(err) {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":        false,
				"provider":  s.cfg.StorageProvider,
				"latencyMs": latencyMs,
				"error":     err.Error(),
			})
			return
		}

		writeJSON(w, http.StatusOK, map[string]any{
			"ok":             true,
			"provider":       s.cfg.StorageProvider,
			"endpoint":       s.cfg.S3Endpoint,
			"bucket":         s.cfg.S3Bucket,
			"manifestExists": manifestExists,
			"latencyMs":      latencyMs,
		})
		return
	}

	// Custom local path read-only check.
	if strings.EqualFold(req.Provider, "local") {
		p := strings.TrimSpace(req.LocalPath)
		if p == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Local path is required"})
			return
		}
		info, err := os.Stat(p)
		latencyMs := time.Since(start).Milliseconds()
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "provider": "local", "latencyMs": latencyMs, "error": err.Error()})
			return
		}
		if !info.IsDir() {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "provider": "local", "latencyMs": latencyMs, "error": "Path is not a directory"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":        true,
			"provider":  "local",
			"localPath": p,
			"latencyMs": latencyMs,
		})
		return
	}

	// Custom S3 read-only connectivity check (never creates or mutates buckets).
	endpoint := strings.TrimSpace(req.Endpoint)
	bucket := strings.TrimSpace(req.Bucket)
	region := strings.TrimSpace(req.Region)
	if endpoint == "" || bucket == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "S3 endpoint and bucket are required"})
		return
	}

	client, err := minio.New(endpoint, &minio.Options{
		Creds:  credentials.NewStaticV4(strings.TrimSpace(req.AccessKey), req.SecretKey, ""),
		Secure: req.UseSSL,
		Region: region,
	})
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":        false,
			"provider":  "s3",
			"latencyMs": time.Since(start).Milliseconds(),
			"error":     fmt.Sprintf("Invalid S3 configuration: %v", err),
		})
		return
	}

	exists, err := client.BucketExists(ctx, bucket)
	latencyMs := time.Since(start).Milliseconds()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":        false,
			"provider":  "s3",
			"endpoint":  endpoint,
			"bucket":    bucket,
			"latencyMs": latencyMs,
			"error":     err.Error(),
		})
		return
	}

	manifestExists := false
	if exists {
		if _, statErr := client.StatObject(ctx, bucket, manifestKey, minio.StatObjectOptions{}); statErr == nil {
			manifestExists = true
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"provider":       "s3",
		"endpoint":       endpoint,
		"bucket":         bucket,
		"bucketExists":   exists,
		"manifestExists": manifestExists,
		"latencyMs":      latencyMs,
	})
}

func isNotFoundProviderErr(err error) bool {
	if err == nil {
		return false
	}
	if os.IsNotExist(err) {
		return true
	}
	resp := minio.ToErrorResponse(err)
	return resp.StatusCode == http.StatusNotFound || resp.Code == "NoSuchKey" || resp.Code == "NoSuchBucket"
}
