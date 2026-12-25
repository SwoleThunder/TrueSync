package server

import (
	"context"
	_ "embed"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/zkvault/vault/internal/config"
	"github.com/zkvault/vault/internal/crypto"
	"github.com/zkvault/vault/internal/engine"
	"github.com/zkvault/vault/internal/providers"
	truesync "github.com/zkvault/vault/internal/sync"
	"golang.org/x/net/webdav"
)

//go:embed ui/session.js
var uiSessionJS []byte

// NewSessionServer creates a Server that supports locked-by-default boot, unlock/lock, and idle auto-lock.
func NewSessionServer(cfg *config.Config, provider providers.Provider, pool *engine.Pool, initialVaultKey []byte) *Server {
	s := newBaseServer(cfg)
	s.provider = provider
	s.pool = pool

	if len(initialVaultKey) > 0 {
		s.activateVaultKey(initialVaultKey)
	}
	return s
}

func (s *Server) activateVaultKey(vaultKey []byte) {
	keyCopy := append([]byte(nil), vaultKey...)
	syncer := truesync.NewSyncer(s.cfg, s.provider, keyCopy, s.pool)
	dav := s.buildWebDAV(syncer)

	s.sessionMu.Lock()
	oldSyncer := s.syncer
	clear(s.vaultKey)
	s.vaultKey = keyCopy
	s.syncer = syncer
	s.dav = dav
	s.lastActivity.Store(time.Now().Unix())
	s.sessionMu.Unlock()

	if oldSyncer != nil {
		oldSyncer.PurgeCaches()
	}
}

// Lock wipes the active vault key and cached plaintext chunks from server memory until unlocked again.
func (s *Server) Lock() {
	s.sessionMu.Lock()
	oldSyncer := s.syncer
	wasUnlocked := oldSyncer != nil
	clear(s.vaultKey)
	s.vaultKey = nil
	s.syncer = nil
	s.dav = nil
	s.sessionMu.Unlock()

	if oldSyncer != nil {
		oldSyncer.PurgeCaches()
	}
	if wasUnlocked {
		slog.Info("Vault session locked and key material cleared from session")
	}
}

// IsLocked reports whether the server currently has no active decryption key loaded.
func (s *Server) IsLocked() bool {
	s.sessionMu.RLock()
	locked := s.syncer == nil
	s.sessionMu.RUnlock()
	return locked
}

func (s *Server) touchActivity() {
	s.lastActivity.Store(time.Now().Unix())
}

// requireUnlocked blocks vault API/WebDAV routes with 423 Locked when no key is active.
func (s *Server) requireUnlocked(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.IsLocked() {
			writeJSON(w, http.StatusLocked, map[string]any{
				"error":  "Vault is locked. Unlock with your passphrase or recovery code.",
				"locked": true,
			})
			return
		}
		s.touchActivity()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) startIdleLockLoop(ctx context.Context) {
	if s.cfg.ServeIdleLockMinutes <= 0 {
		return
	}
	timeout := time.Duration(s.cfg.ServeIdleLockMinutes) * time.Minute
	ticker := time.NewTicker(15 * time.Second)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if s.IsLocked() {
					continue
				}
				last := time.Unix(s.lastActivity.Load(), 0)
				if time.Since(last) >= timeout {
					slog.Info("Vault session idle timeout reached; auto-locking", "idleMinutes", s.cfg.ServeIdleLockMinutes)
					s.Lock()
				}
			}
		}
	}()
}

func (s *Server) registerSessionRoutes(mux *http.ServeMux) {
	mux.Handle("/api/session/status", s.authMiddleware(http.HandlerFunc(s.handleSessionStatus)))
	mux.Handle("/api/session/unlock", s.authMiddleware(http.HandlerFunc(s.handleSessionUnlock)))
	mux.Handle("/api/session/lock", s.authMiddleware(http.HandlerFunc(s.handleSessionLock)))
	mux.Handle("/api/session/keyfile", s.authMiddleware(http.HandlerFunc(s.handleSessionCreateKeyfile)))
	mux.Handle("/api/session/setup", s.authMiddleware(http.HandlerFunc(s.handleSessionSetup)))
	mux.Handle("/assets/session.js", s.authMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		_, _ = w.Write(uiSessionJS)
	})))
}

func (s *Server) handleSessionStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	locked := s.IsLocked()
	var expiresAt string
	if !locked && s.cfg.ServeIdleLockMinutes > 0 {
		exp := time.Unix(s.lastActivity.Load(), 0).Add(time.Duration(s.cfg.ServeIdleLockMinutes) * time.Minute).UTC()
		expiresAt = exp.Format(time.RFC3339)
	}
	hasManifest := false
	if s.provider != nil {
		if _, err := s.provider.Stat(r.Context(), s.cfg.VaultManifestKey); err == nil {
			hasManifest = true
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"locked":          locked,
		"hasKeyfile":      crypto.KeyfileExists(s.cfg.VaultKeyfilePath),
		"hasManifest":     hasManifest,
		"keyfilePath":     s.cfg.VaultKeyfilePath,
		"idleLockMinutes": s.cfg.ServeIdleLockMinutes,
		"canLock":         s.provider != nil,
		"expiresAt":       expiresAt,
	})
}

func (s *Server) handleSessionUnlock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.provider == nil || s.pool == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Session unlock not configured"})
		return
	}

	var req struct {
		Passphrase   string `json:"passphrase"`
		RecoveryCode string `json:"recoveryCode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON body"})
		return
	}

	var masterKey crypto.MasterKey
	var err error
	if code := strings.TrimSpace(req.RecoveryCode); code != "" {
		masterKey, err = crypto.ParseRecoveryCode(code)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Invalid recovery code"})
			return
		}
	} else if req.Passphrase != "" {
		kf, loadErr := crypto.LoadKeyfile(s.cfg.VaultKeyfilePath)
		if loadErr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "No vault.key found; unlock with your recovery code first"})
			return
		}
		masterKey, err = crypto.OpenKeyfile(kf, req.Passphrase)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Incorrect passphrase"})
			return
		}
	} else {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Provide a passphrase or recovery code"})
		return
	}
	defer clear(masterKey)

	vaultKey := masterKey.DeriveVaultKey(s.cfg.PersonalPepper)
	defer clear(vaultKey)

	// Verify key decrypts the existing remote manifest before activating the session.
	probeSyncer := truesync.NewSyncer(s.cfg, s.provider, append([]byte(nil), vaultKey...), s.pool)
	defer probeSyncer.PurgeCaches()
	if _, err := probeSyncer.ManifestSnapshot(r.Context()); err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Key does not match this vault's encrypted manifest"})
		return
	}

	s.activateVaultKey(vaultKey)
	slog.Info("Vault session unlocked")
	writeJSON(w, http.StatusOK, map[string]any{"locked": false})
}

func (s *Server) handleSessionLock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.Lock()
	writeJSON(w, http.StatusOK, map[string]any{"locked": true})
}

// handleSessionCreateKeyfile wraps a provided recovery code into vault.key with Argon2id.
func (s *Server) handleSessionCreateKeyfile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		RecoveryCode string `json:"recoveryCode"`
		Passphrase   string `json:"passphrase"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON body"})
		return
	}
	mk, err := crypto.ParseRecoveryCode(strings.TrimSpace(req.RecoveryCode))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid recovery code"})
		return
	}
	defer clear(mk)

	kf, err := crypto.SealKeyfile(mk, req.Passphrase)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := crypto.SaveKeyfile(s.cfg.VaultKeyfilePath, kf); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	slog.Info("Created Argon2id vault keyfile via server", "path", s.cfg.VaultKeyfilePath)
	writeJSON(w, http.StatusCreated, map[string]any{"saved": true, "path": s.cfg.VaultKeyfilePath})
}

func (s *Server) buildWebDAV(syncer *truesync.Syncer) *webdav.Handler {
	return &webdav.Handler{
		Prefix:     "/dav",
		FileSystem: NewVaultFSWithAnalytics(syncer, &s.mu, s.analytics),
		LockSystem: webdav.NewMemLS(),
		Logger: func(r *http.Request, err error) {
			if err != nil {
				slog.Warn("WebDAV request error", "method", r.Method, "path", r.URL.Path, "error", err)
			}
		},
	}
}

// handleSessionSetup runs first-time vault initialization or recovery-code import, saves vault.key, and unlocks.
func (s *Server) handleSessionSetup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.provider == nil || s.pool == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Session setup not available"})
		return
	}
	if crypto.KeyfileExists(s.cfg.VaultKeyfilePath) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "vault.key already exists; unlock with your passphrase instead"})
		return
	}

	var req struct {
		Mode         string `json:"mode"` // "create" | "import"
		RecoveryCode string `json:"recoveryCode"`
		Passphrase   string `json:"passphrase"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON body"})
		return
	}

	hasManifest := false
	if _, err := s.provider.Stat(r.Context(), s.cfg.VaultManifestKey); err == nil {
		hasManifest = true
	}

	var mk crypto.MasterKey
	var err error
	if req.Mode == "import" || strings.TrimSpace(req.RecoveryCode) != "" {
		mk, err = crypto.ParseRecoveryCode(strings.TrimSpace(req.RecoveryCode))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid recovery code"})
			return
		}
	} else {
		if hasManifest {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "An encrypted vault already exists in storage; choose Import Existing Recovery Code"})
			return
		}
		mk, err = crypto.GenerateMasterKey()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to generate master key"})
			return
		}
	}
	defer clear(mk)

	vaultKey := mk.DeriveVaultKey(s.cfg.PersonalPepper)
	defer clear(vaultKey)

	// If importing into an existing vault, verify the key decrypts manifest.zkv before saving vault.key.
	if hasManifest {
		probe := truesync.NewSyncer(s.cfg, s.provider, append([]byte(nil), vaultKey...), s.pool)
		defer probe.PurgeCaches()
		if _, err := probe.ManifestSnapshot(r.Context()); err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Recovery code does not match the existing encrypted vault"})
			return
		}
	}

	kf, err := crypto.SealKeyfile(mk, req.Passphrase)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := crypto.SaveKeyfile(s.cfg.VaultKeyfilePath, kf); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	s.activateVaultKey(vaultKey)
	slog.Info("Completed first-run vault setup and unlocked session", "path", s.cfg.VaultKeyfilePath)
	writeJSON(w, http.StatusCreated, map[string]any{
		"locked":       false,
		"recoveryCode": mk.ToRecoveryCode(),
		"keyfilePath":  s.cfg.VaultKeyfilePath,
	})
}
