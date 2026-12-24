package server

import (
	_ "embed"
	"encoding/json"
	"errors"
	"net/http"
	"os"
)

//go:embed ui/maintenance.js
var uiMaintenanceJS []byte

// registerMaintenanceRoutes attaches Trash, Version History, Doctor, and GC endpoints.
func (s *Server) registerMaintenanceRoutes(mux *http.ServeMux) {
	mux.Handle("/api/trash", s.authMiddleware(s.requireUnlocked(http.HandlerFunc(s.handleTrashList))))
	mux.Handle("/api/trash/restore", s.authMiddleware(s.requireUnlocked(http.HandlerFunc(s.handleTrashRestore))))
	mux.Handle("/api/trash/item", s.authMiddleware(s.requireUnlocked(http.HandlerFunc(s.handleTrashPurge))))
	mux.Handle("/api/trash/empty", s.authMiddleware(s.requireUnlocked(http.HandlerFunc(s.handleTrashEmpty))))
	mux.Handle("/api/versions", s.authMiddleware(s.requireUnlocked(http.HandlerFunc(s.handleVersionsList))))
	mux.Handle("/api/versions/restore", s.authMiddleware(s.requireUnlocked(http.HandlerFunc(s.handleVersionRestore))))
	mux.Handle("/api/status", s.authMiddleware(s.requireUnlocked(http.HandlerFunc(s.handleStatus))))
	mux.Handle("/api/doctor", s.authMiddleware(s.requireUnlocked(http.HandlerFunc(s.handleDoctor))))
	mux.Handle("/api/gc", s.authMiddleware(s.requireUnlocked(http.HandlerFunc(s.handleGC))))
	mux.Handle("/assets/maintenance.js", s.authMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		_, _ = w.Write(uiMaintenanceJS)
	})))
}

func (s *Server) handleTrashList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	items, err := s.syncer.ListTrash(r.Context())
	s.mu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleTrashRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Missing trash id"})
		return
	}
	s.mu.Lock()
	restoredPath, err := s.syncer.RestoreTrash(r.Context(), req.ID)
	s.mu.Unlock()
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, os.ErrNotExist) {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"restoredPath": restoredPath})
}

func (s *Server) handleTrashPurge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id := r.URL.Query().Get("id")
	if id == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Missing id parameter"})
		return
	}
	s.mu.Lock()
	err := s.syncer.PurgeTrash(r.Context(), id)
	s.mu.Unlock()
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, os.ErrNotExist) {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "purged"})
}

func (s *Server) handleTrashEmpty(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	count, err := s.syncer.EmptyTrash(r.Context())
	s.mu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"purged": count})
}

func (s *Server) handleVersionsList(w http.ResponseWriter, r *http.Request) {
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
	versions, err := s.syncer.ListVersions(r.Context(), relPath)
	s.mu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"path": relPath, "versions": versions})
}

func (s *Server) handleVersionRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Path      string `json:"path"`
		ObjectKey string `json:"objectKey"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Path == "" || req.ObjectKey == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Missing path or objectKey"})
		return
	}
	s.mu.Lock()
	err := s.syncer.RestoreVersion(r.Context(), req.Path, req.ObjectKey)
	s.mu.Unlock()
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, os.ErrNotExist) {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "restored"})
}

func (s *Server) handleDoctor(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	rep, err := s.syncer.Doctor(r.Context())
	s.mu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleGC(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Apply bool `json:"apply"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	s.mu.Lock()
	res, err := s.syncer.GC(r.Context(), !req.Apply)
	s.mu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	st, err := s.syncer.Status(r.Context())
	s.mu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, st)
}
