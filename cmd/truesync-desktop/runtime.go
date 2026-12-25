//go:build desktop

package main

import (
	"context"
	"fmt"
	"html"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/joho/godotenv"
	"github.com/zkvault/vault/internal/cli"
	"github.com/zkvault/vault/internal/config"
	"github.com/zkvault/vault/internal/crypto"
	"github.com/zkvault/vault/internal/engine"
	"github.com/zkvault/vault/internal/server"
	truesync "github.com/zkvault/vault/internal/sync"
)

// desktopRuntime manages either a remote TrueSync URL or an embedded local loopback server.
type desktopRuntime struct {
	cfg        *config.Config
	envSource  string
	listenURL  string
	httpServer *http.Server
	vaultSrv   *server.Server
	pool       *engine.Pool
	cancelPool context.CancelFunc
}

// loadDesktopEnv resolves portable .env configuration from TRUESYNC_ENV_FILE, CWD, or XDG config.
func loadDesktopEnv() string {
	if explicit := strings.TrimSpace(os.Getenv("TRUESYNC_ENV_FILE")); explicit != "" {
		if err := godotenv.Load(explicit); err == nil {
			return explicit
		}
	}
	if _, err := os.Stat(".env"); err == nil {
		_ = godotenv.Load(".env")
		if abs, err := filepath.Abs(".env"); err == nil {
			return abs
		}
		return ".env"
	}
	if cfgDir, err := os.UserConfigDir(); err == nil {
		xdgEnv := filepath.Join(cfgDir, "truesync", ".env")
		if _, err := os.Stat(xdgEnv); err == nil {
			_ = godotenv.Load(xdgEnv)
			return xdgEnv
		}
	}
	return "(environment defaults)"
}

// startDesktopRuntime attaches to TRUESYNC_REMOTE_URL if configured, or boots an embedded loopback server.
func startDesktopRuntime() (*desktopRuntime, error) {
	envSource := loadDesktopEnv()
	cfg := config.LoadConfig()
	cli.SetupLogging(cfg)

	// Allow attaching Wails directly to an already-running Docker/systemd TrueSync server to avoid duplicate engines.
	if remoteURL := strings.TrimSpace(os.Getenv("TRUESYNC_REMOTE_URL")); remoteURL != "" {
		if !strings.HasSuffix(remoteURL, "/") {
			remoteURL += "/"
		}
		slog.Info("TrueSync Desktop attaching to configured remote server", "url", remoteURL, "env", envSource)
		return &desktopRuntime{
			cfg:       cfg,
			envSource: envSource,
			listenURL: remoteURL,
		}, nil
	}

	// When launched outside a repo with no explicit storage overrides, keep desktop state inside XDG data dir.
	if os.Getenv("VAULT_STORAGE_PATH") == "" && !fileOrDirExists("./storage") {
		if baseDir, err := defaultDesktopDataDir(); err == nil {
			cfg.VaultStoragePath = filepath.Join(baseDir, "vault")
			if os.Getenv("VAULT_TEMP_PATH") == "" {
				cfg.VaultTempPath = filepath.Join(baseDir, "temp")
			}
			if os.Getenv("VAULT_KEYFILE_PATH") == "" {
				cfg.VaultKeyfilePath = filepath.Join(baseDir, "vault", "vault.key")
			}
		}
	}

	// Loopback desktop sessions do not require HTTP Basic Auth unless explicitly requested.
	requireAuth, _ := strconv.ParseBool(strings.TrimSpace(os.Getenv("DESKTOP_REQUIRE_AUTH")))
	if !requireAuth {
		cfg.ServePassword = ""
	}

	listenAddr := strings.TrimSpace(os.Getenv("DESKTOP_LISTEN_ADDR"))
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("failed binding desktop loopback listener on %s: %w", listenAddr, err)
	}

	rt := &desktopRuntime{
		cfg:       cfg,
		envSource: envSource,
		listenURL: "http://" + ln.Addr().String() + "/",
	}

	poolCtx, cancelPool := context.WithCancel(context.Background())
	rt.cancelPool = cancelPool

	initCtx, cancelInit := context.WithTimeout(context.Background(), 12*time.Second)
	provider, provErr := truesync.NewProvider(initCtx, cfg)
	cancelInit()

	var handler http.Handler
	if provErr != nil {
		slog.Error("Desktop storage provider initialization failed", "provider", cfg.StorageProvider, "error", provErr)
		handler = startupErrorHandler(cfg, envSource, provErr)
	} else {
		pool := engine.NewPool(cfg.MaxWorkers)
		pool.Start(poolCtx)
		rt.pool = pool

		initialKey := tryAutoUnlockDesktopKey(cfg)
		srv := server.NewSessionServer(cfg, provider, pool, initialKey)
		clear(initialKey)

		rt.vaultSrv = srv
		handler = srv.Handler()
	}

	rt.httpServer = &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 15 * time.Second,
	}

	go func() {
		slog.Info("TrueSync desktop loopback server started",
			"url", rt.listenURL,
			"env", envSource,
			"provider", cfg.StorageProvider,
		)
		if err := rt.httpServer.Serve(ln); err != nil && err != http.ErrServerClosed {
			slog.Error("Desktop loopback server error", "error", err)
		}
	}()

	return rt, nil
}

// shutdown locks the active vault session, wipes memory, and drains the loopback HTTP server.
func (r *desktopRuntime) shutdown(ctx context.Context) {
	if r == nil {
		return
	}
	if r.vaultSrv != nil {
		r.vaultSrv.Lock()
	}
	if r.httpServer != nil {
		shutdownCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_ = r.httpServer.Shutdown(shutdownCtx)
		cancel()
	}
	if r.cancelPool != nil {
		r.cancelPool()
	}
	if r.pool != nil {
		r.pool.Close()
	}
}

// tryAutoUnlockDesktopKey unlocks automatically only if recovery code or passphrase env/file is configured.
func tryAutoUnlockDesktopKey(cfg *config.Config) []byte {
	if code := strings.TrimSpace(os.Getenv("VAULT_RECOVERY_CODE")); code != "" {
		if mk, err := crypto.ParseRecoveryCode(code); err == nil {
			defer clear(mk)
			return mk.DeriveVaultKey(cfg.PersonalPepper)
		}
	}
	if !crypto.KeyfileExists(cfg.VaultKeyfilePath) {
		return nil
	}
	pass := os.Getenv("VAULT_PASSPHRASE")
	if pass == "" && strings.TrimSpace(cfg.VaultPassphraseFile) != "" {
		if raw, err := os.ReadFile(strings.TrimSpace(cfg.VaultPassphraseFile)); err == nil {
			pass = strings.TrimRight(string(raw), "\r\n")
			clear(raw)
		}
	}
	if pass == "" {
		return nil
	}
	kf, err := crypto.LoadKeyfile(cfg.VaultKeyfilePath)
	if err != nil {
		return nil
	}
	mk, err := crypto.OpenKeyfile(kf, pass)
	if err != nil {
		return nil
	}
	defer clear(mk)
	return mk.DeriveVaultKey(cfg.PersonalPepper)
}

func defaultDesktopDataDir() (string, error) {
	if xdg := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); xdg != "" {
		return filepath.Join(xdg, "truesync"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "share", "truesync"), nil
}

func fileOrDirExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// startupErrorHandler renders a readable in-window diagnostics card if the configured storage endpoint is unreachable.
func startupErrorHandler(cfg *config.Config, envSource string, initErr error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		page := fmt.Sprintf(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>%s — Storage Connection Error</title>
<style>
  body{margin:0;min-height:100vh;background:#0e1014;color:#e6eaf0;font-family:system-ui,-apple-system,sans-serif;display:flex;align-items:center;justify-content:center;padding:24px;}
  .card{max-width:620px;width:100%%;background:#171b22;border:1px solid #262c36;border-radius:6px;padding:24px;}
  h2{margin:0 0 8px;font-size:18px;}
  p{margin:0 0 14px;color:#8b95a5;font-size:13.5px;line-height:1.5;}
  pre{background:#0e1014;border:1px solid #262c36;border-radius:4px;padding:12px;overflow:auto;font-size:12.5px;color:#f87171;white-space:pre-wrap;word-break:break-word;}
  .meta{font-size:12.5px;color:#8b95a5;margin-top:12px;line-height:1.6;}
  code{background:#0e1014;padding:2px 6px;border-radius:3px;color:#e6eaf0;font-family:ui-monospace,monospace;}
</style></head><body><div class="card">
  <h2>Unable to Connect to Storage Backend</h2>
  <p>TrueSync Desktop could not initialize the configured storage provider. Check your environment configuration and relaunch.</p>
  <pre>%s</pre>
  <div class="meta">
    <div><strong>Config Loaded:</strong> <code>%s</code></div>
    <div><strong>STORAGE_PROVIDER:</strong> <code>%s</code></div>
    <div><strong>S3_ENDPOINT:</strong> <code>%s</code></div>
    <div style="margin-top:10px;">Tip: If your local RustFS container runs in Docker, host apps reach it via <code>S3_ENDPOINT=127.0.0.1:9000</code> (instead of Docker-only <code>s3:9000</code>).</div>
  </div>
</div></body></html>`,
			html.EscapeString(cfg.AppTitle),
			html.EscapeString(initErr.Error()),
			html.EscapeString(envSource),
			html.EscapeString(cfg.StorageProvider),
			html.EscapeString(cfg.S3Endpoint),
		)
		_, _ = w.Write([]byte(page))
	})
}
