package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/zkvault/vault/internal/crypto"
)

// registerKeyRoutes exposes key metadata, passphrase rekey, and crash-safe master-key rotation APIs.
func (s *Server) registerKeyRoutes(mux *http.ServeMux) {
	vaultRoute := func(h http.HandlerFunc) http.Handler {
		return s.authMiddleware(s.requireUnlocked(h))
	}
	mux.Handle("/api/key/info", vaultRoute(s.handleKeyInfo))
	mux.Handle("/api/key/rekey", vaultRoute(s.handleKeyRekey))
	mux.Handle("/api/key/rotate", vaultRoute(s.handleKeyRotate))
}

// keyFingerprint returns a non-secret 16-hex-character identifier derived from the active vault key
// so users can confirm two devices share the same key without exposing key material.
func keyFingerprint(vaultKey []byte) string {
	if len(vaultKey) == 0 {
		return ""
	}
	h := sha256.New()
	h.Write([]byte("truesync-key-fingerprint-v1:"))
	h.Write(vaultKey)
	return strings.ToUpper(hex.EncodeToString(h.Sum(nil)[:8]))
}

func (s *Server) handleKeyInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	s.sessionMu.RLock()
	fp := keyFingerprint(s.vaultKey)
	s.sessionMu.RUnlock()

	resp := map[string]any{
		"hasKeyfile":        false,
		"keyfilePath":       s.cfg.VaultKeyfilePath,
		"hasPassphraseFile": strings.TrimSpace(s.cfg.VaultPassphraseFile) != "",
		"personalPepperSet": s.cfg.PersonalPepper != "",
		"cipherSuite":       s.cfg.DefaultCipherSuite,
		"idleLockMinutes":   s.cfg.ServeIdleLockMinutes,
		"keyFingerprint":    fp,
	}

	if kf, err := crypto.LoadKeyfile(s.cfg.VaultKeyfilePath); err == nil {
		resp["hasKeyfile"] = true
		resp["kdf"] = kf.KDF
		resp["time"] = kf.Time
		resp["memoryKiB"] = kf.MemoryKiB
		resp["threads"] = kf.Threads
		if !kf.CreatedAt.IsZero() {
			resp["createdAt"] = kf.CreatedAt.UTC().Format(time.RFC3339)
		}
		if !kf.UpdatedAt.IsZero() {
			resp["updatedAt"] = kf.UpdatedAt.UTC().Format(time.RFC3339)
		}
	}

	writeJSON(w, http.StatusOK, resp)
}

// handleKeyRekey rotates the passphrase wrapping local vault.key without re-encrypting remote blobs.
func (s *Server) handleKeyRekey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		CurrentPassphrase string `json:"currentPassphrase"`
		RecoveryCode      string `json:"recoveryCode"`
		NewPassphrase     string `json:"newPassphrase"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON body"})
		return
	}
	if len(req.NewPassphrase) < 8 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "New passphrase must be at least 8 characters"})
		return
	}

	origKF, kfErr := crypto.LoadKeyfile(s.cfg.VaultKeyfilePath)
	mk, err := s.verifyCallerMasterKey(origKF, kfErr, req.CurrentPassphrase, req.RecoveryCode)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
		return
	}
	defer clear(mk)

	newKF, err := crypto.SealKeyfile(mk, req.NewPassphrase)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if origKF != nil && !origKF.CreatedAt.IsZero() {
		newKF.CreatedAt = origKF.CreatedAt
	}
	if err := crypto.SaveKeyfile(s.cfg.VaultKeyfilePath, newKF); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	slog.Info("Rotated vault.key passphrase via server API", "path", s.cfg.VaultKeyfilePath)
	writeJSON(w, http.StatusOK, map[string]any{
		"rekeyed":   true,
		"path":      s.cfg.VaultKeyfilePath,
		"updatedAt": newKF.UpdatedAt.UTC().Format(time.RFC3339),
	})
}

// handleKeyRotate performs crash-safe Master Key rotation: verifies caller credentials, stages
// vault.key.new, stream-re-encrypts all remote objects, swaps vault.key, and hot-swaps the active session.
func (s *Server) handleKeyRotate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		CurrentPassphrase string `json:"currentPassphrase"`
		RecoveryCode      string `json:"recoveryCode"`
		NewPassphrase     string `json:"newPassphrase"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON body"})
		return
	}

	origKF, kfErr := crypto.LoadKeyfile(s.cfg.VaultKeyfilePath)
	hasKeyfile := kfErr == nil && origKF != nil

	oldMK, err := s.verifyCallerMasterKey(origKF, kfErr, req.CurrentPassphrase, req.RecoveryCode)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
		return
	}
	defer clear(oldMK)

	// Determine passphrase for the updated keyfile when vault.key exists on disk.
	targetPass := req.NewPassphrase
	if targetPass == "" && req.CurrentPassphrase != "" {
		targetPass = req.CurrentPassphrase
	}
	if hasKeyfile && len(targetPass) < 8 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Provide newPassphrase (min 8 chars) to update local vault.key"})
		return
	}

	newMK, err := crypto.GenerateMasterKey()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed generating new master key"})
		return
	}
	defer clear(newMK)

	stagedPath := ""
	if hasKeyfile || targetPass != "" {
		newKF, sealErr := crypto.SealKeyfile(newMK, targetPass)
		if sealErr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": sealErr.Error()})
			return
		}
		if origKF != nil && !origKF.CreatedAt.IsZero() {
			newKF.CreatedAt = origKF.CreatedAt
		}
		stagedPath = s.cfg.VaultKeyfilePath + ".new"
		if saveErr := crypto.SaveKeyfile(stagedPath, newKF); saveErr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": saveErr.Error()})
			return
		}
	}

	newVaultKey := newMK.DeriveVaultKey(s.cfg.PersonalPepper)
	defer clear(newVaultKey)

	s.mu.Lock()
	report, rotErr := s.syncer.RotateVaultKey(r.Context(), newVaultKey)
	s.mu.Unlock()
	if rotErr != nil {
		if stagedPath != "" {
			_ = os.Remove(stagedPath)
		}
		writeJSON(w, http.StatusConflict, map[string]string{"error": rotErr.Error()})
		return
	}

	if stagedPath != "" {
		if renameErr := os.Rename(stagedPath, s.cfg.VaultKeyfilePath); renameErr != nil {
			slog.Error("Remote key rotation succeeded, but keyfile rename failed",
				"stagedPath", stagedPath,
				"targetPath", s.cfg.VaultKeyfilePath,
				"error", renameErr,
			)
		}
	}

	// Hot-swap the live server session and WebDAV handler onto the rotated key.
	if s.provider != nil && s.pool != nil {
		s.activateVaultKey(newVaultKey)
	} else {
		s.sessionMu.Lock()
		clear(s.vaultKey)
		s.vaultKey = append([]byte(nil), newVaultKey...)
		s.sessionMu.Unlock()
	}

	slog.Info("Completed Master Key rotation via server API",
		"objectsRotated", report.ObjectsRotated,
		"manifestRev", report.ManifestRevision,
	)

	writeJSON(w, http.StatusOK, map[string]any{
		"rotated":        true,
		"recoveryCode":   newMK.ToRecoveryCode(),
		"keyFingerprint": keyFingerprint(newVaultKey),
		"report":         report,
	})
}

// verifyCallerMasterKey unwraps the MasterKey from recoveryCode or keyfile+passphrase
// and verifies it matches the active unlocked vault session.
func (s *Server) verifyCallerMasterKey(kf *crypto.Keyfile, kfErr error, passphrase, recoveryCode string) (crypto.MasterKey, error) {
	var mk crypto.MasterKey
	var err error
	if code := strings.TrimSpace(recoveryCode); code != "" {
		mk, err = crypto.ParseRecoveryCode(code)
		if err != nil {
			return nil, err
		}
	} else if passphrase != "" {
		if kfErr != nil || kf == nil {
			return nil, os.ErrNotExist
		}
		mk, err = crypto.OpenKeyfile(kf, passphrase)
		if err != nil {
			return nil, err
		}
	} else {
		return nil, http.ErrNoCookie
	}

	derived := mk.DeriveVaultKey(s.cfg.PersonalPepper)
	defer clear(derived)

	s.sessionMu.RLock()
	activeKey := append([]byte(nil), s.vaultKey...)
	s.sessionMu.RUnlock()
	defer clear(activeKey)

	if len(activeKey) > 0 && subtle.ConstantTimeCompare(derived, activeKey) != 1 {
		clear(mk)
		return nil, os.ErrPermission
	}
	return mk, nil
}
