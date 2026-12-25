//go:build desktop

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/joho/godotenv"
	wailsrt "github.com/wailsapp/wails/v2/pkg/runtime"
	"github.com/zkvault/vault/internal/cli"
	"github.com/zkvault/vault/internal/config"
	"github.com/zkvault/vault/internal/crypto"
	"github.com/zkvault/vault/internal/engine"
	"github.com/zkvault/vault/internal/server"
	truesync "github.com/zkvault/vault/internal/sync"
)

const desktopDropBridgeJS = `(function () {
  let lastPayload = '';
  function syncState(dirOverride) {
    const st = window.TrueSyncUI && window.TrueSyncUI.state;
    if (!st) return;
    const view = String(st.view || 'files');
    const dir = String(dirOverride !== undefined ? dirOverride : (st.cwd || '')).replace(/^\/+|\/+$/g, '');
    const payload = JSON.stringify({ view, dir });
    if (payload === lastPayload) return;
    lastPayload = payload;
    fetch('/_desktop/cwd', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: payload }).catch(() => {});
  }
  document.addEventListener('click', () => setTimeout(() => syncState(), 0), true);
  window.addEventListener('dragenter', () => {
    const st = window.TrueSyncUI && window.TrueSyncUI.state;
    if (!st || st.dragRowPath) return;
    syncState(st.cwd || '');
  }, true);
  window.addEventListener('dragover', e => {
    const st = window.TrueSyncUI && window.TrueSyncUI.state;
    if (!st || st.dragRowPath) return;
    const row = e.target && e.target.closest && e.target.closest('tr[data-type="dir"], tr[data-type="parent"]');
    syncState(row ? (row.dataset.path || '') : (st.cwd || ''));
  }, true);
  window.addEventListener('drop', e => {
    const st = window.TrueSyncUI && window.TrueSyncUI.state;
    if (st && st.dragRowPath) return;
    syncState();
    const dt = e.dataTransfer;
    const hasFiles = dt && dt.files && dt.files.length > 0;
    const types = dt ? Array.from(dt.types || []) : [];
    if (!hasFiles && types.includes('text/uri-list')) {
      e.preventDefault();
      e.stopImmediatePropagation();
      const overlay = document.getElementById('dropOverlay');
      if (overlay) overlay.classList.remove('active');
      document.querySelectorAll('.drop-target').forEach(el => el.classList.remove('drop-target'));
      if (st) st.dragDepth = 0;
    }
  }, true);
})();`

// desktopRuntime manages either a remote TrueSync URL or an embedded local loopback server.
type desktopRuntime struct {
	cfg           *config.Config
	envSource     string
	listenURL     string
	httpServer    *http.Server
	vaultSrv      *server.Server
	pool          *engine.Pool
	cancelPool    context.CancelFunc
	dropCtx       context.Context
	cancelDrop    context.CancelFunc
	dropMu        sync.Mutex
	dropView      string
	dropTargetDir string
	uploadMu      sync.Mutex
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

	dropCtx, cancelDrop := context.WithCancel(context.Background())

	// Allow attaching Wails directly to an already-running Docker/systemd TrueSync server to avoid duplicate engines.
	if remoteURL := strings.TrimSpace(os.Getenv("TRUESYNC_REMOTE_URL")); remoteURL != "" {
		if !strings.HasSuffix(remoteURL, "/") {
			remoteURL += "/"
		}
		slog.Info("TrueSync Desktop attaching to configured remote server", "url", remoteURL, "env", envSource)
		return &desktopRuntime{
			cfg:        cfg,
			envSource:  envSource,
			listenURL:  remoteURL,
			dropCtx:    dropCtx,
			cancelDrop: cancelDrop,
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
		cancelDrop()
		return nil, fmt.Errorf("failed binding desktop loopback listener on %s: %w", listenAddr, err)
	}

	rt := &desktopRuntime{
		cfg:        cfg,
		envSource:  envSource,
		listenURL:  "http://" + ln.Addr().String() + "/",
		dropCtx:    dropCtx,
		cancelDrop: cancelDrop,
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
		handler = rt.wrapDesktopHandler(srv.Handler())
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

// wrapDesktopHandler injects the loopback-only drop-target sync script and /_desktop/cwd endpoint.
func (r *desktopRuntime) wrapDesktopHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/_desktop/cwd":
			if req.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			raw, _ := io.ReadAll(io.LimitReader(req.Body, 4096))
			var statePayload struct {
				View string `json:"view"`
				Dir  string `json:"dir"`
			}
			r.dropMu.Lock()
			if json.Unmarshal(raw, &statePayload) == nil && statePayload.View != "" {
				r.dropView = strings.TrimSpace(statePayload.View)
				r.dropTargetDir = strings.Trim(strings.TrimSpace(statePayload.Dir), "/")
			} else {
				r.dropTargetDir = strings.Trim(strings.TrimSpace(string(raw)), "/")
			}
			r.dropMu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return

		case "/_desktop/drop.js":
			w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
			_, _ = io.WriteString(w, desktopDropBridgeJS)
			return

		case "/":
			if req.Method == http.MethodGet {
				rec := &bufferedResponseWriter{header: make(http.Header)}
				next.ServeHTTP(rec, req)
				body := rec.buf.Bytes()
				if strings.Contains(rec.header.Get("Content-Type"), "text/html") {
					body = bytes.Replace(body, []byte("</body>"), []byte("  <script src=\"/_desktop/drop.js\"></script>\n</body>"), 1)
				}
				for k, vals := range rec.header {
					if strings.EqualFold(k, "Content-Length") {
						continue
					}
					for _, v := range vals {
						w.Header().Add(k, v)
					}
				}
				status := rec.status
				if status == 0 {
					status = http.StatusOK
				}
				w.WriteHeader(status)
				_, _ = w.Write(body)
				return
			}
		}
		next.ServeHTTP(w, req)
	})
}

type bufferedResponseWriter struct {
	header http.Header
	buf    bytes.Buffer
	status int
}

func (b *bufferedResponseWriter) Header() http.Header         { return b.header }
func (b *bufferedResponseWriter) WriteHeader(code int)        { b.status = code }
func (b *bufferedResponseWriter) Write(p []byte) (int, error) { return b.buf.Write(p) }

// progressReader reports throttled byte read progress while streaming a local file over HTTP.
type progressReader struct {
	r        io.Reader
	total    int64
	read     int64
	lastEmit time.Time
	doneSent bool
	onUpdate func(loaded, total int64)
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if n > 0 {
		p.read += int64(n)
		if p.onUpdate != nil {
			now := time.Now()
			if p.total > 0 && p.read >= p.total {
				if !p.doneSent {
					p.doneSent = true
					p.lastEmit = now
					p.onUpdate(p.read, p.total)
				}
			} else if now.Sub(p.lastEmit) >= 80*time.Millisecond {
				p.lastEmit = now
				p.onUpdate(p.read, p.total)
			}
		}
	}
	return n, err
}

// attachFileDrop wires Wails' native OS file drop events to stream local files/folders directly to the vault.
func (r *desktopRuntime) attachFileDrop(uiCtx context.Context) {
	wailsrt.OnFileDrop(uiCtx, func(x, y int, paths []string) {
		if len(paths) == 0 {
			return
		}
		copied := append([]string(nil), paths...)
		go r.handleNativeFileDrop(uiCtx, copied)
	})
}

type nativeDropTask struct {
	isDir     bool
	localPath string
	vaultPath string
	size      int64
}

func (r *desktopRuntime) handleNativeFileDrop(uiCtx context.Context, rawPaths []string) {
	r.uploadMu.Lock()
	defer r.uploadMu.Unlock()

	r.dropMu.Lock()
	activeView := r.dropView
	targetDir := r.dropTargetDir
	r.dropMu.Unlock()

	if activeView != "" && activeView != "files" {
		r.setUIStatus(uiCtx, "Switch to All Files or a folder before dropping files to upload.", true)
		return
	}

	var tasks []nativeDropTask
	var skipped []string

	for _, raw := range rawPaths {
		localPath, err := normalizeDroppedPath(raw)
		if err != nil {
			skipped = append(skipped, err.Error())
			continue
		}
		info, err := os.Stat(localPath)
		if err != nil {
			skipped = append(skipped, fmt.Sprintf("%s: %v", filepath.Base(localPath), err))
			continue
		}
		if !info.IsDir() {
			tasks = append(tasks, nativeDropTask{
				localPath: localPath,
				vaultPath: joinVaultPath(targetDir, filepath.Base(localPath)),
				size:      info.Size(),
			})
			continue
		}

		rootName := filepath.Base(localPath)
		walkErr := filepath.WalkDir(localPath, func(p string, d fs.DirEntry, wErr error) error {
			if wErr != nil {
				return wErr
			}
			rel, err := filepath.Rel(localPath, p)
			if err != nil {
				return err
			}
			var relVault string
			if rel == "." {
				relVault = rootName
			} else {
				relVault = path.Join(rootName, filepath.ToSlash(rel))
			}
			vaultPath := joinVaultPath(targetDir, relVault)
			if d.IsDir() {
				tasks = append(tasks, nativeDropTask{isDir: true, vaultPath: vaultPath})
				return nil
			}
			fi, err := d.Info()
			if err != nil {
				return err
			}
			if !fi.Mode().IsRegular() {
				return nil
			}
			tasks = append(tasks, nativeDropTask{
				localPath: p,
				vaultPath: vaultPath,
				size:      fi.Size(),
			})
			return nil
		})
		if walkErr != nil {
			skipped = append(skipped, fmt.Sprintf("%s: %v", rootName, walkErr))
		}
	}

	if len(tasks) == 0 {
		msg := "No uploadable local files detected in drop"
		if len(skipped) > 0 {
			msg = skipped[0]
		}
		r.setUIStatus(uiCtx, msg, true)
		return
	}

	defer r.updateTransferBar(uiCtx, false, "", "", "", 0)

	client := &http.Client{}
	uploaded := 0
	for idx, task := range tasks {
		if r.dropCtx.Err() != nil {
			return
		}
		countLabel := fmt.Sprintf("%d / %d", idx+1, len(tasks))

		if task.isDir {
			r.updateTransferBar(uiCtx, true, "Creating Folder", countLabel, task.vaultPath, 100)
			if err := r.createVaultDir(r.dropCtx, client, task.vaultPath); err != nil {
				r.setUIStatus(uiCtx, fmt.Sprintf("Folder creation failed: %v", err), true)
				return
			}
			continue
		}

		r.updateTransferBar(
			uiCtx,
			true,
			"Uploading & Encrypting",
			countLabel,
			fmt.Sprintf("%s (%s)", task.vaultPath, formatDropBytes(task.size)),
			0,
		)

		err := r.streamUploadLocalFile(r.dropCtx, client, task.localPath, task.vaultPath, task.size, func(loaded, total int64) {
			pct := 100
			if total > 0 {
				pct = int((loaded * 100) / total)
				if pct > 100 {
					pct = 100
				}
			}
			title := "Uploading & Encrypting"
			label := fmt.Sprintf("%s — %d%% (%s / %s)", task.vaultPath, pct, formatDropBytes(loaded), formatDropBytes(total))
			if total > 0 && loaded >= total {
				title = "Finalizing Storage Commit"
				label = fmt.Sprintf("%s — 100%% (writing encrypted object...)", task.vaultPath)
			}
			r.updateTransferBar(uiCtx, true, title, countLabel, label, pct)
		})
		if err != nil {
			slog.Error("Native desktop drop upload failed", "file", task.localPath, "vaultPath", task.vaultPath, "error", err)
			r.setUIStatus(uiCtx, fmt.Sprintf("Upload failed (%s): %v", path.Base(task.vaultPath), err), true)
			return
		}
		uploaded++
	}

	r.refreshUI(uiCtx)
	if len(skipped) > 0 {
		r.setUIStatus(uiCtx, fmt.Sprintf("Uploaded %d file(s); skipped: %s", uploaded, skipped[0]), true)
		return
	}
	r.setUIStatus(uiCtx, fmt.Sprintf("Uploaded %d file(s)", uploaded), false)
}

func (r *desktopRuntime) createVaultDir(ctx context.Context, client *http.Client, vaultDir string) error {
	payload, _ := json.Marshal(map[string]string{"path": vaultDir})
	endpoint := strings.TrimRight(r.listenURL, "/") + "/api/mkdir"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	r.applyAuth(req)

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusLocked {
		return fmt.Errorf("vault is locked — unlock before dropping files")
	}
	if resp.StatusCode >= 300 {
		return parseAPIError(resp)
	}
	return nil
}

func (r *desktopRuntime) streamUploadLocalFile(ctx context.Context, client *http.Client, localPath, vaultPath string, size int64, onProgress func(loaded, total int64)) error {
	f, err := os.Open(localPath)
	if err != nil {
		return err
	}
	defer f.Close()

	var body io.Reader = http.NoBody
	if size > 0 {
		body = &progressReader{
			r:        f,
			total:    size,
			onUpdate: onProgress,
		}
	}

	endpoint := strings.TrimRight(r.listenURL, "/") + "/api/upload?path=" + url.QueryEscape(vaultPath)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint, body)
	if err != nil {
		return err
	}
	// Exact ContentLength lets EncryptAndUploadStream skip the extra plaintext temp spool on multi-GB files.
	req.ContentLength = size
	req.Header.Set("Content-Type", "application/octet-stream")
	r.applyAuth(req)

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusLocked {
		return fmt.Errorf("vault is locked — unlock before dropping files")
	}
	if resp.StatusCode >= 300 {
		return parseAPIError(resp)
	}
	if onProgress != nil {
		onProgress(size, size)
	}
	return nil
}

func (r *desktopRuntime) applyAuth(req *http.Request) {
	if r.cfg.ServePassword == "" {
		return
	}
	user := r.cfg.ServeUsername
	if user == "" {
		user = "vault"
	}
	req.SetBasicAuth(user, r.cfg.ServePassword)
}

func (r *desktopRuntime) updateTransferBar(uiCtx context.Context, active bool, title, count, fileLabel string, pct int) {
	if uiCtx == nil {
		return
	}
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	tJSON, _ := json.Marshal(title)
	cJSON, _ := json.Marshal(count)
	fJSON, _ := json.Marshal(fileLabel)
	js := fmt.Sprintf(
		`(function(){`+
			`var bar=document.getElementById('transferBar');if(!bar)return;`+
			`if(!%t){bar.classList.remove('active');return;}`+
			`bar.classList.add('active');`+
			`var t=document.getElementById('transferTitle');if(t)t.textContent=%s;`+
			`var c=document.getElementById('transferCount');if(c)c.textContent=%s;`+
			`var f=document.getElementById('transferFile');if(f)f.textContent=%s;`+
			`var fill=document.getElementById('transferFill');if(fill)fill.style.width='%d%%';`+
			`})();`,
		active,
		string(tJSON),
		string(cJSON),
		string(fJSON),
		pct,
	)
	wailsrt.WindowExecJS(uiCtx, js)
}

func (r *desktopRuntime) setUIStatus(uiCtx context.Context, msg string, isErr bool) {
	if uiCtx == nil {
		return
	}
	encoded, _ := json.Marshal(msg)
	js := fmt.Sprintf(
		`(function(){var el=document.getElementById('statusLine');if(el){el.textContent=%s;el.style.color=%t?'var(--danger)':'';}})();`,
		string(encoded),
		isErr,
	)
	wailsrt.WindowExecJS(uiCtx, js)
}

func (r *desktopRuntime) refreshUI(uiCtx context.Context) {
	if uiCtx == nil {
		return
	}
	wailsrt.WindowExecJS(uiCtx, `if(window.TrueSyncUI && typeof window.TrueSyncUI.loadVault === 'function'){ window.TrueSyncUI.loadVault(); }`)
}

func normalizeDroppedPath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("empty dropped path")
	}
	if strings.HasPrefix(trimmed, "file://") {
		u, err := url.Parse(trimmed)
		if err != nil {
			return "", fmt.Errorf("invalid file URI: %w", err)
		}
		if decoded, err := url.PathUnescape(u.Path); err == nil {
			return decoded, nil
		}
		return u.Path, nil
	}
	if strings.Contains(trimmed, "://") {
		return "", fmt.Errorf("remote share URI (%s) cannot be read via drag-and-drop; mount the share locally or use Upload Files", strings.SplitN(trimmed, "://", 2)[0]+"://")
	}
	return trimmed, nil
}

func joinVaultPath(dir, name string) string {
	cleanDir := strings.Trim(strings.TrimSpace(dir), "/")
	cleanName := strings.Trim(strings.TrimSpace(name), "/")
	if cleanDir == "" {
		return cleanName
	}
	return cleanDir + "/" + cleanName
}

func parseAPIError(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	var payload struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &payload) == nil && payload.Error != "" {
		return fmt.Errorf("%s", payload.Error)
	}
	return fmt.Errorf("server returned HTTP %d", resp.StatusCode)
}

func formatDropBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}

// shutdown locks the active vault session, wipes memory, and drains the loopback HTTP server.
func (r *desktopRuntime) shutdown(ctx context.Context) {
	if r == nil {
		return
	}
	if r.cancelDrop != nil {
		r.cancelDrop()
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
