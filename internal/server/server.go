package server

import (
	"bytes"
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"net/http"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zkvault/vault/internal/benchmark"
	"github.com/zkvault/vault/internal/config"
	"github.com/zkvault/vault/internal/engine"
	"github.com/zkvault/vault/internal/providers"
	truesync "github.com/zkvault/vault/internal/sync"
	"golang.org/x/net/webdav"
)

//go:embed ui/index.html
var uiIndexHTML []byte

// Server exposes the zero-knowledge Browser Vault UI, JSON API, and WebDAV drive.
type Server struct {
	cfg          *config.Config
	provider     providers.Provider
	pool         *engine.Pool
	analytics    *Analytics
	sessionMu    sync.RWMutex
	vaultKey     []byte
	lastActivity atomic.Int64
	syncer       *truesync.Syncer
	mu           sync.Mutex
	dav          *webdav.Handler
	handler      http.Handler
}

// New constructs an already-unlocked Server wired to an existing Syncer.
func New(cfg *config.Config, syncer *truesync.Syncer) *Server {
	s := newBaseServer(cfg)
	s.syncer = syncer
	s.dav = s.buildWebDAV(syncer)
	s.lastActivity.Store(time.Now().Unix())
	return s
}

func newBaseServer(cfg *config.Config) *Server {
	s := &Server{
		cfg:       cfg,
		analytics: NewAnalytics(),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealth)
	s.registerSessionRoutes(mux)

	vaultRoute := func(h http.HandlerFunc) http.Handler {
		return s.authMiddleware(s.requireUnlocked(h))
	}

	mux.Handle("/dav", vaultRoute(s.handleDAV))
	mux.Handle("/dav/", vaultRoute(s.handleDAV))
	mux.Handle("/api/info", s.authMiddleware(http.HandlerFunc(s.handleInfo)))
	mux.Handle("/api/files", vaultRoute(s.handleFiles))
	mux.Handle("/api/mkdir", vaultRoute(s.handleMkdir))
	mux.Handle("/api/download", vaultRoute(s.handleDownload))
	mux.Handle("/api/upload", vaultRoute(s.handleUpload))
	mux.Handle("/api/rename", vaultRoute(s.handleRename))
	mux.Handle("/api/copy", vaultRoute(s.handleCopy))
	mux.Handle("/api/favorite", vaultRoute(s.handleFavorite))
	mux.Handle("/api/inspect", vaultRoute(s.handleInspect))
	mux.Handle("/api/benchmark", s.authMiddleware(http.HandlerFunc(s.handleBenchmark)))
	s.registerMaintenanceRoutes(mux)
	s.registerPairingRoutes(mux)
	s.registerKeyRoutes(mux)
	s.registerAnalyticsRoutes(mux)
	s.registerProviderRoutes(mux)
	s.registerMetadataRoutes(mux)
	mux.Handle("/api/file", vaultRoute(s.handleDelete))
	mux.Handle("/", s.authMiddleware(http.HandlerFunc(s.handleUI)))

	s.handler = mux
	return s
}

// Handler returns the configured http.Handler for serving or httptest usage.
func (s *Server) Handler() http.Handler {
	return s.handler
}

// ListenAndServe starts the HTTP server and gracefully drains connections on ctx cancellation.
func (s *Server) ListenAndServe(ctx context.Context) error {
	addr := s.cfg.ServeAddr
	if addr == "" {
		addr = ":8080"
	}

	if s.cfg.ServePassword == "" {
		slog.Warn("SERVE_PASSWORD is empty; Browser UI and WebDAV are running without Basic Auth (keep bound to localhost or behind SSO)")
	}

	httpServer := &http.Server{
		Addr:              addr,
		Handler:           s.handler,
		ReadHeaderTimeout: 15 * time.Second,
	}

	s.startIdleLockLoop(ctx)
	errCh := make(chan error, 1)
	go func() {
		slog.Info("Zero-Knowledge Vault server listening",
			"addr", addr,
			"ui", "/",
			"webdav", "/dav/",
			"authEnabled", s.cfg.ServePassword != "",
		)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		slog.Info("Shutting down vault server gracefully")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return httpServer.Shutdown(shutdownCtx)
	case err := <-errCh:
		return err
	}
}

func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.ServePassword == "" {
			next.ServeHTTP(w, r)
			return
		}

		expectedUser := s.cfg.ServeUsername
		if expectedUser == "" {
			expectedUser = "vault"
		}

		user, pass, ok := r.BasicAuth()
		userMatch := subtle.ConstantTimeCompare([]byte(user), []byte(expectedUser)) == 1
		passMatch := subtle.ConstantTimeCompare([]byte(pass), []byte(s.cfg.ServePassword)) == 1

		if !ok || !userMatch || !passMatch {
			w.Header().Set("WWW-Authenticate", `Basic realm="TrueSync Vault"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleDAV(w http.ResponseWriter, r *http.Request) {
	s.sessionMu.RLock()
	dav := s.dav
	s.sessionMu.RUnlock()
	if dav == nil {
		http.Error(w, "Vault is locked", http.StatusLocked)
		return
	}
	dav.ServeHTTP(w, r)
}

func (s *Server) handleUI(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	html := bytes.Replace(
		uiIndexHTML,
		[]byte("</body>"),
		[]byte("  <script src=\"/assets/settings.js\"></script>\n  <script src=\"/assets/explorer.js\"></script>\n  <script src=\"/assets/metadata.js\"></script>\n</body>"),
		1,
	)
	_, _ = w.Write(html)
}

func (s *Server) handleInfo(w http.ResponseWriter, r *http.Request) {
	title := s.cfg.AppTitle
	if title == "" {
		title = "TrueSync"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"title":         title,
		"appName":       s.cfg.AppName,
		"version":       config.Version,
		"provider":      s.cfg.StorageProvider,
		"s3Bucket":      s.cfg.S3Bucket,
		"s3Endpoint":    s.cfg.S3Endpoint,
		"manifestKey":   s.cfg.VaultManifestKey,
		"cipherSuite":   s.cfg.DefaultCipherSuite,
		"maxUploadMB":   s.cfg.ServeMaxUploadMB,
		"maxDownloadMB": s.cfg.ServeMaxDownloadMB,
		"webdavPath":    "/dav/",
	})
}

func (s *Server) handleFiles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	s.mu.Lock()
	manifest, err := s.syncer.ManifestSnapshot(r.Context())
	s.mu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	type apiFile struct {
		Path      string    `json:"path"`
		ObjectKey string    `json:"object_key"`
		SHA256    string    `json:"sha256"`
		Size      int64     `json:"size"`
		SyncedAt  time.Time `json:"synced_at"`
		Favorite  bool      `json:"favorite"`
	}
	type apiDir struct {
		Path      string    `json:"path"`
		CreatedAt time.Time `json:"created_at"`
		Favorite  bool      `json:"favorite"`
	}

	dirMap := make(map[string]time.Time)
	for d, ts := range manifest.Dirs {
		dirMap[d] = ts
	}

	filePaths := make([]string, 0, len(manifest.Files))
	for p, entry := range manifest.Files {
		filePaths = append(filePaths, p)
		parent := path.Dir(p)
		for parent != "." && parent != "/" && parent != "" {
			if existing, ok := dirMap[parent]; !ok || entry.SyncedAt.After(existing) {
				dirMap[parent] = entry.SyncedAt
			}
			parent = path.Dir(parent)
		}
	}
	sort.Strings(filePaths)

	files := make([]apiFile, 0, len(filePaths))
	for _, p := range filePaths {
		e := manifest.Files[p]
		files = append(files, apiFile{
			Path:      p,
			ObjectKey: e.ObjectKey,
			SHA256:    e.SHA256,
			Size:      e.Size,
			SyncedAt:  e.SyncedAt,
			Favorite:  manifest.Favorites[p],
		})
	}

	dirPaths := make([]string, 0, len(dirMap))
	for d := range dirMap {
		dirPaths = append(dirPaths, d)
	}
	sort.Strings(dirPaths)

	dirs := make([]apiDir, 0, len(dirPaths))
	for _, d := range dirPaths {
		dirs = append(dirs, apiDir{
			Path:      d,
			CreatedAt: dirMap[d],
			Favorite:  manifest.Favorites[d],
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"files": files,
		"dirs":  dirs,
	})
}

func (s *Server) handleMkdir(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON body"})
		return
	}

	s.mu.Lock()
	err := s.syncer.CreateDir(r.Context(), req.Path)
	s.mu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	cleanPath, _ := truesync.CleanRelPath(req.Path)
	writeJSON(w, http.StatusCreated, map[string]string{"path": cleanPath})
}

// handleDownload streams decrypted chunks on demand via ZKV1 RangeReader with ETag/If-Range and live telemetry.
func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	relPath := r.URL.Query().Get("path")
	if relPath == "" {
		http.Error(w, "Missing path parameter", http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	entry, err := s.syncer.StatEntry(r.Context(), relPath)
	s.mu.Unlock()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	if s.cfg.ServeMaxDownloadMB > 0 && entry.Size > int64(s.cfg.ServeMaxDownloadMB)<<20 {
		http.Error(w, fmt.Sprintf("File exceeds configured download limit (%d MiB)", s.cfg.ServeMaxDownloadMB), http.StatusRequestEntityTooLarge)
		return
	}

	rr, err := s.syncer.OpenRangeReader(r.Context(), entry)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer rr.Close()

	source := "http-download"
	if r.URL.Query().Get("inline") == "1" {
		source = "http-stream"
	}
	trackedRS, finish := s.analytics.TrackReadSeeker(rr, relPath, source, entry.Size)
	defer finish()

	fileName := strings.ReplaceAll(path.Base(relPath), `"`, "")
	disposition := "attachment"
	if r.URL.Query().Get("inline") == "1" {
		disposition = "inline"
	}

	if ct := mime.TypeByExtension(path.Ext(relPath)); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	// Expose strong ETag before ServeContent so browsers and media players get If-Range and 304 caching.
	if etag := entryETag(entry); etag != "" {
		w.Header().Set("ETag", etag)
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf(`%s; filename="%s"`, disposition, fileName))
	w.Header().Set("X-Content-Type-Options", "nosniff")

	modTime := entry.SyncedAt
	if modTime.IsZero() {
		modTime = time.Now().UTC()
	}

	http.ServeContent(w, r, fileName, modTime, trackedRS)
}

func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	if s.cfg.ServeMaxUploadMB > 0 {
		maxBytes := int64(s.cfg.ServeMaxUploadMB) << 20
		if r.ContentLength > maxBytes {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{
				"error": fmt.Sprintf("File exceeds configured upload limit (%d MiB)", s.cfg.ServeMaxUploadMB),
			})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	}

	switch r.Method {
	case http.MethodPut:
		targetPath := strings.TrimSpace(r.URL.Query().Get("path"))
		if targetPath == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Missing path query parameter"})
			return
		}
		if _, err := truesync.CleanRelPath(targetPath); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}

		trackedBody, finish := s.analytics.TrackReader(r.Body, targetPath, "http-upload", r.ContentLength)
		entry, err := s.syncer.EncryptAndUploadStream(r.Context(), trackedBody, r.ContentLength)
		finish()
		if err != nil {
			slog.Error("Streaming upload failed", "path", targetPath, "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}

		s.mu.Lock()
		cleanPath, err := s.syncer.CommitUploadedEntry(r.Context(), targetPath, entry)
		s.mu.Unlock()
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}

		writeJSON(w, http.StatusCreated, map[string]any{
			"path":       cleanPath,
			"object_key": entry.ObjectKey,
			"size":       entry.Size,
			"synced_at":  entry.SyncedAt,
		})

	case http.MethodPost:
		mr, err := r.MultipartReader()
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid multipart upload: " + err.Error()})
			return
		}

		var folder, relName, explicitPath string
		var uploadedEntry truesync.FileEntry
		var gotFile bool

		for {
			part, err := mr.NextPart()
			if err != nil {
				break
			}
			switch part.FormName() {
			case "path":
				b, _ := readLimitedString(part, 4096)
				explicitPath = strings.TrimSpace(b)
			case "folder":
				b, _ := readLimitedString(part, 4096)
				folder = strings.Trim(strings.TrimSpace(b), "/")
			case "relativePath":
				b, _ := readLimitedString(part, 4096)
				relName = strings.Trim(strings.TrimSpace(b), "/")
			case "file":
				if relName == "" {
					relName = part.FileName()
				}
				trackedPart, finish := s.analytics.TrackReader(part, relName, "http-upload", -1)
				entry, upErr := s.syncer.EncryptAndUploadStream(r.Context(), trackedPart, -1)
				finish()
				_ = part.Close()
				if upErr != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": upErr.Error()})
					return
				}
				uploadedEntry = entry
				gotFile = true
				continue
			}
			_ = part.Close()
		}

		if !gotFile {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Missing file field"})
			return
		}

		targetPath := explicitPath
		if targetPath == "" {
			if folder != "" {
				targetPath = folder + "/" + relName
			} else {
				targetPath = relName
			}
		}

		s.mu.Lock()
		cleanPath, err := s.syncer.CommitUploadedEntry(r.Context(), targetPath, uploadedEntry)
		s.mu.Unlock()
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}

		writeJSON(w, http.StatusCreated, map[string]any{
			"path":       cleanPath,
			"object_key": uploadedEntry.ObjectKey,
			"size":       uploadedEntry.Size,
			"synced_at":  uploadedEntry.SyncedAt,
		})

	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleRename(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		OldPath string `json:"oldPath"`
		NewPath string `json:"newPath"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON body"})
		return
	}

	s.mu.Lock()
	err := s.syncer.RenamePath(r.Context(), req.OldPath, req.NewPath)
	s.mu.Unlock()
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, os.ErrNotExist) {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "renamed"})
}

func (s *Server) handleCopy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		SrcPath string `json:"srcPath"`
		DstPath string `json:"dstPath"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON body"})
		return
	}

	s.mu.Lock()
	err := s.syncer.CopyPath(r.Context(), req.SrcPath, req.DstPath)
	s.mu.Unlock()
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, os.ErrNotExist) {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "copied"})
}

func (s *Server) handleFavorite(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Path     string `json:"path"`
		Favorite bool   `json:"favorite"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON body"})
		return
	}

	s.mu.Lock()
	fav, err := s.syncer.SetFavorite(r.Context(), req.Path, req.Favorite)
	s.mu.Unlock()
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, os.ErrNotExist) {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"path": req.Path, "favorite": fav})
}

func (s *Server) handleInspect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	relPath := r.URL.Query().Get("path")
	if relPath == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Missing path parameter"})
		return
	}

	s.mu.Lock()
	info, err := s.syncer.InspectRawHeader(r.Context(), relPath)
	s.mu.Unlock()
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, os.ErrNotExist) {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleBenchmark(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		SizeMB int `json:"sizeMB"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	sizeMB := req.SizeMB
	if sizeMB <= 0 {
		sizeMB = 32
	}
	if sizeMB > 256 {
		sizeMB = 256
	}

	report, err := benchmark.Run(r.Context(), s.cfg, sizeMB)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	relPath := r.URL.Query().Get("path")
	if relPath == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Missing path parameter"})
		return
	}

	s.mu.Lock()
	removed, err := s.syncer.DeletePath(r.Context(), relPath)
	s.mu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if removed == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "Path not found"})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"removed": removed})
}

func readLimitedString(r interface{ Read([]byte) (int, error) }, max int) (string, error) {
	buf := make([]byte, max)
	n, err := r.Read(buf)
	return string(buf[:n]), err
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
