package sync

import (
	"context"
	"time"
)

// VaultStatus summarizes the current encrypted manifest revision and inventory.
type VaultStatus struct {
	ManifestPresent  bool      `json:"manifest_present"`
	Revision         uint64    `json:"revision"`
	WriterID         string    `json:"writer_id"`
	UpdatedAt        time.Time `json:"updated_at"`
	ActiveFiles      int       `json:"active_files"`
	Directories      int       `json:"directories"`
	Favorites        int       `json:"favorites"`
	ArchivedVersions int       `json:"archived_versions"`
	TrashItems       int       `json:"trash_items"`
	TotalPlainBytes  int64     `json:"total_plain_bytes"`
}

// Status decrypts manifest.zkv and returns revision, writer, and storage summary metrics.
func (s *Syncer) Status(ctx context.Context) (VaultStatus, error) {
	manifest, hasRemote, err := s.loadRemoteManifestRaw(ctx)
	if err != nil {
		return VaultStatus{}, err
	}

	st := VaultStatus{
		ManifestPresent: hasRemote,
		Revision:        manifest.Revision,
		WriterID:        manifest.WriterID,
		UpdatedAt:       manifest.UpdatedAt,
		ActiveFiles:     len(manifest.Files),
		Directories:     len(manifest.Dirs),
		Favorites:       len(manifest.Favorites),
		TrashItems:      len(manifest.Trash),
	}
	for _, f := range manifest.Files {
		st.TotalPlainBytes += f.Size
	}
	for _, vlist := range manifest.Versions {
		st.ArchivedVersions += len(vlist)
	}
	return st, nil
}
