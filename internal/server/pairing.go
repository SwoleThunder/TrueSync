package server

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/skip2/go-qrcode"
	"github.com/zkvault/vault/internal/crypto"
	truesync "github.com/zkvault/vault/internal/sync"
)

// registerPairingRoutes wires offline device pairing and device registry endpoints.
func (s *Server) registerPairingRoutes(mux *http.ServeMux) {
	vaultRoute := func(h http.HandlerFunc) http.Handler {
		return s.authMiddleware(s.requireUnlocked(h))
	}
	mux.Handle("/api/pair/create", vaultRoute(s.handlePairCreate))
	mux.Handle("/api/devices", vaultRoute(s.handleDevices))
}

// handlePairCreate verifies the caller's passphrase or recovery code, seals a PIN-encrypted
// pairing bundle, and returns both the URI and a base64 PNG QR code data URL.
func (s *Server) handlePairCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Passphrase   string `json:"passphrase"`
		RecoveryCode string `json:"recoveryCode"`
		PIN          string `json:"pin"`
		Endpoint     string `json:"endpoint"`
		UseSSL       *bool  `json:"useSSL"`
		TTLMinutes   int    `json:"ttlMinutes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON body"})
		return
	}

	var mk crypto.MasterKey
	var err error
	if code := strings.TrimSpace(req.RecoveryCode); code != "" {
		mk, err = crypto.ParseRecoveryCode(code)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Invalid recovery code"})
			return
		}
	} else if req.Passphrase != "" {
		kf, loadErr := crypto.LoadKeyfile(s.cfg.VaultKeyfilePath)
		if loadErr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "No vault.key found; provide recoveryCode instead"})
			return
		}
		mk, err = crypto.OpenKeyfile(kf, req.Passphrase)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Incorrect passphrase"})
			return
		}
	} else {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Confirm your passphrase or recovery code to generate a pairing bundle"})
		return
	}
	defer clear(mk)

	// Confirm the unwrapped MasterKey matches the active unlocked vault session when available.
	derived := mk.DeriveVaultKey(s.cfg.PersonalPepper)
	defer clear(derived)
	s.sessionMu.RLock()
	activeKey := append([]byte(nil), s.vaultKey...)
	s.sessionMu.RUnlock()
	defer clear(activeKey)
	if len(activeKey) > 0 && subtle.ConstantTimeCompare(derived, activeKey) != 1 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Provided key does not match the active vault session"})
		return
	}

	pin := strings.TrimSpace(req.PIN)
	if pin == "" {
		pin, err = crypto.GeneratePairingPIN()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed generating pairing PIN"})
			return
		}
	}

	endpoint := s.cfg.S3Endpoint
	if strings.TrimSpace(req.Endpoint) != "" {
		endpoint = strings.TrimSpace(req.Endpoint)
	}
	useSSL := s.cfg.S3UseSSL
	if req.UseSSL != nil {
		useSSL = *req.UseSSL
	}
	ttlMinutes := req.TTLMinutes
	if ttlMinutes <= 0 {
		ttlMinutes = 15
	}
	ttl := time.Duration(ttlMinutes) * time.Minute

	payload := crypto.PairingPayload{
		PersonalPepper:     s.cfg.PersonalPepper,
		StorageProvider:    s.cfg.StorageProvider,
		S3Endpoint:         endpoint,
		S3Bucket:           s.cfg.S3Bucket,
		S3Region:           s.cfg.S3Region,
		S3AccessKey:        s.cfg.S3AccessKey,
		S3SecretKey:        s.cfg.S3SecretKey,
		S3UseSSL:           useSSL,
		VaultManifestKey:   s.cfg.VaultManifestKey,
		DefaultCipherSuite: s.cfg.DefaultCipherSuite,
	}

	uri, err := crypto.SealPairingBundle(payload, mk, pin, ttl)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	pngBytes, err := qrcode.Encode(uri, qrcode.Low, 280)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed generating QR image"})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"uri":          uri,
		"pin":          pin,
		"expiresAt":    time.Now().UTC().Add(ttl).Format(time.RFC3339),
		"endpoint":     endpoint,
		"useSSL":       useSSL,
		"provider":     s.cfg.StorageProvider,
		"qrPngDataUrl": "data:image/png;base64," + base64.StdEncoding.EncodeToString(pngBytes),
	})
}

// handleDevices lists, registers, or removes paired devices tracked in manifest.zkv.
func (s *Server) handleDevices(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		currentID, _ := truesync.LoadOrCreateDeviceID(s.cfg.VaultStoragePath)
		s.mu.Lock()
		devices, err := s.syncer.ListDevices(r.Context())
		s.mu.Unlock()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"currentDeviceId": currentID,
			"devices":         devices,
		})

	case http.MethodPost:
		var req struct {
			Name string `json:"name"`
			Mode string `json:"mode"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if strings.TrimSpace(req.Mode) == "" {
			req.Mode = "server"
		}

		s.mu.Lock()
		dev, err := s.syncer.CurrentDeviceEntry(req.Name, req.Mode)
		if err == nil {
			dev, err = s.syncer.RegisterDevice(r.Context(), dev)
		}
		s.mu.Unlock()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, dev)

	case http.MethodDelete:
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Missing id query parameter"})
			return
		}
		s.mu.Lock()
		removed, err := s.syncer.RemoveDevice(r.Context(), id)
		s.mu.Unlock()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if !removed {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "Device not found"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"removed": true, "id": id})

	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}
