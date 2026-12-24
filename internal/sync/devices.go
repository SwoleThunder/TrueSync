package sync

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

// LoadOrCreateDeviceID persists a stable random device identifier alongside vault.key.
func LoadOrCreateDeviceID(storageDir string) (string, error) {
	if storageDir == "" {
		storageDir = "."
	}
	idPath := filepath.Join(storageDir, "device.id")
	if raw, err := os.ReadFile(idPath); err == nil {
		if id := strings.TrimSpace(string(raw)); id != "" {
			return id, nil
		}
	}

	if err := os.MkdirAll(storageDir, 0700); err != nil {
		return "", err
	}
	var b [8]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "", fmt.Errorf("failed generating device ID: %w", err)
	}
	id := "dev-" + hex.EncodeToString(b[:])
	if err := os.WriteFile(idPath, []byte(id+"\n"), 0600); err != nil {
		return "", err
	}
	return id, nil
}

// CurrentDeviceEntry builds a DeviceEntry for the running host with optional custom display name.
func (s *Syncer) CurrentDeviceEntry(name, mode string) (DeviceEntry, error) {
	id, err := LoadOrCreateDeviceID(s.cfg.VaultStoragePath)
	if err != nil {
		return DeviceEntry{}, err
	}
	if strings.TrimSpace(name) == "" {
		host, _ := os.Hostname()
		if host == "" {
			host = "TrueSync Node"
		}
		name = host
	}
	if strings.TrimSpace(mode) == "" {
		mode = "cli"
	}
	now := time.Now().UTC()
	return DeviceEntry{
		ID:       id,
		Name:     strings.TrimSpace(name),
		Platform: runtime.GOOS,
		Arch:     runtime.GOARCH,
		Mode:     strings.TrimSpace(mode),
		AddedAt:  now,
		LastSeen: now,
	}, nil
}

// RegisterDevice records or refreshes a device entry inside manifest.zkv using atomic CAS commits.
func (s *Syncer) RegisterDevice(ctx context.Context, dev DeviceEntry) (DeviceEntry, error) {
	if dev.ID == "" {
		return DeviceEntry{}, fmt.Errorf("device ID is required")
	}
	manifest, _, err := s.loadRemoteManifest(ctx)
	if err != nil {
		return DeviceEntry{}, err
	}

	now := time.Now().UTC()
	if existing, ok := manifest.Devices[dev.ID]; ok && !existing.AddedAt.IsZero() {
		dev.AddedAt = existing.AddedAt
	} else if dev.AddedAt.IsZero() {
		dev.AddedAt = now
	}
	dev.LastSeen = now

	manifest.Devices[dev.ID] = dev
	manifest.UpdatedAt = now

	if err := s.saveRemoteManifest(ctx, manifest); err != nil {
		return DeviceEntry{}, fmt.Errorf("failed saving device registration: %w", err)
	}
	return dev, nil
}

// ListDevices returns all devices registered in manifest.zkv ordered by most recently seen.
func (s *Syncer) ListDevices(ctx context.Context) ([]DeviceEntry, error) {
	manifest, _, err := s.loadRemoteManifest(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]DeviceEntry, 0, len(manifest.Devices))
	for _, d := range manifest.Devices {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].LastSeen.Equal(out[j].LastSeen) {
			return out[i].LastSeen.After(out[j].LastSeen)
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// RemoveDevice deletes a device entry from manifest.zkv.
func (s *Syncer) RemoveDevice(ctx context.Context, deviceID string) (bool, error) {
	manifest, hasRemote, err := s.loadRemoteManifest(ctx)
	if err != nil {
		return false, err
	}
	if !hasRemote {
		return false, nil
	}
	if _, exists := manifest.Devices[deviceID]; !exists {
		return false, nil
	}
	delete(manifest.Devices, deviceID)
	manifest.UpdatedAt = time.Now().UTC()
	if err := s.saveRemoteManifest(ctx, manifest); err != nil {
		return false, err
	}
	return true, nil
}
