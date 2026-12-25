package server

import (
	_ "embed"
	"errors"
	"net/http"
	"os"

	"github.com/zkvault/vault/internal/metadata"
)

//go:embed ui/metadata.js
var uiMetadataJS []byte

func (s *Server) registerMetadataRoutes(mux *http.ServeMux) {
	vaultRoute := func(h http.HandlerFunc) http.Handler {
		return s.authMiddleware(s.requireUnlocked(h))
	}
	mux.Handle("/api/metadata", vaultRoute(s.handleMetadata))
	mux.Handle("/assets/metadata.js", s.authMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		_, _ = w.Write(uiMetadataJS)
	})))
}

// handleMetadata extracts EXIF, video/audio codec, duration, GPS coordinates, and document metadata on demand.
func (s *Server) handleMetadata(w http.ResponseWriter, r *http.Request) {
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
	entry, err := s.syncer.StatEntry(r.Context(), relPath)
	s.mu.Unlock()
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, os.ErrNotExist) {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}

	rr, err := s.syncer.OpenRangeReader(r.Context(), entry)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	defer rr.Close()

	// Disable sequential prefetching so metadata extraction only touches header/atom chunks.
	rr.SetReadahead(0)

	info, err := metadata.Extract(rr, relPath, entry.Size)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, info)
}
