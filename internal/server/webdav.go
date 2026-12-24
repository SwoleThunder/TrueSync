package server

import (
	"context"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/webdav"
	"github.com/zkvault/vault/internal/crypto/v1"
	truesync "github.com/zkvault/vault/internal/sync"
)

// VaultFS implements webdav.FileSystem backed by TrueSync's encrypted manifest and opaque blobs.
type VaultFS struct {
	syncer    *truesync.Syncer
	mu        *sync.Mutex
	analytics *Analytics
}

// NewVaultFS creates a mutex-coordinated WebDAV filesystem over an encrypted vault.
func NewVaultFS(syncer *truesync.Syncer, mu *sync.Mutex) *VaultFS {
	return NewVaultFSWithAnalytics(syncer, mu, nil)
}

// NewVaultFSWithAnalytics creates a WebDAV filesystem instrumented with live streaming telemetry.
func NewVaultFSWithAnalytics(syncer *truesync.Syncer, mu *sync.Mutex, analytics *Analytics) *VaultFS {
	return &VaultFS{
		syncer:    syncer,
		mu:        mu,
		analytics: analytics,
	}
}

// normalizeDAVPath converts a WebDAV path into a clean relative vault path ("" for root).
func normalizeDAVPath(name string) (string, error) {
	cleaned := path.Clean("/" + strings.ReplaceAll(name, "\\", "/"))
	if cleaned == "/" {
		return "", nil
	}
	return truesync.CleanRelPath(cleaned)
}

// dirExistsLocked checks whether rel is a directory in manifest.Dirs or inferred from file paths.
func (fs *VaultFS) dirExistsLocked(manifest *truesync.Manifest, rel string) (bool, time.Time) {
	if rel == "" {
		mod := manifest.UpdatedAt
		if mod.IsZero() {
			mod = time.Now().UTC()
		}
		return true, mod
	}
	if t, ok := manifest.Dirs[rel]; ok {
		if t.IsZero() {
			t = time.Now().UTC()
		}
		return true, t
	}
	prefix := rel + "/"
	var latest time.Time
	found := false
	for p, entry := range manifest.Files {
		if strings.HasPrefix(p, prefix) {
			found = true
			if entry.SyncedAt.After(latest) {
				latest = entry.SyncedAt
			}
		}
	}
	for d, ts := range manifest.Dirs {
		if strings.HasPrefix(d, prefix) {
			found = true
			if ts.After(latest) {
				latest = ts
			}
		}
	}
	if found && latest.IsZero() {
		latest = time.Now().UTC()
	}
	return found, latest
}

// Mkdir persists a new directory inside manifest.zkv.
func (fs *VaultFS) Mkdir(ctx context.Context, name string, perm os.FileMode) error {
	rel, err := normalizeDAVPath(name)
	if err != nil {
		return os.ErrInvalid
	}
	if rel == "" {
		return os.ErrExist
	}

	fs.mu.Lock()
	defer fs.mu.Unlock()

	manifest, err := fs.syncer.ManifestSnapshot(ctx)
	if err != nil {
		return err
	}
	if _, isFile := manifest.Files[rel]; isFile {
		return os.ErrExist
	}
	if isDir, _ := fs.dirExistsLocked(manifest, rel); isDir {
		return os.ErrExist
	}

	parent := path.Dir(rel)
	if parent == "." {
		parent = ""
	}
	if parent != "" {
		if parentExists, _ := fs.dirExistsLocked(manifest, parent); !parentExists {
			return os.ErrNotExist
		}
	}

	return fs.syncer.CreateDir(ctx, rel)
}

// Stat returns metadata for a file or directory inside the encrypted vault.
func (fs *VaultFS) Stat(ctx context.Context, name string) (os.FileInfo, error) {
	rel, err := normalizeDAVPath(name)
	if err != nil {
		return nil, os.ErrNotExist
	}

	fs.mu.Lock()
	defer fs.mu.Unlock()

	manifest, err := fs.syncer.ManifestSnapshot(ctx)
	if err != nil {
		return nil, err
	}

	if rel == "" {
		mod := manifest.UpdatedAt
		if mod.IsZero() {
			mod = time.Now().UTC()
		}
		return &davFileInfo{name: "/", isDir: true, modTime: mod}, nil
	}

	if entry, ok := manifest.Files[rel]; ok {
		return entryFileInfo(path.Base(rel), entry), nil
	}
	if isDir, mod := fs.dirExistsLocked(manifest, rel); isDir {
		return &davFileInfo{name: path.Base(rel), isDir: true, modTime: mod}, nil
	}
	return nil, os.ErrNotExist
}

// OpenFile opens a directory for listing, a lazy seekable RangeReader for reading, or a write buffer.
func (fs *VaultFS) OpenFile(ctx context.Context, name string, flag int, perm os.FileMode) (webdav.File, error) {
	rel, err := normalizeDAVPath(name)
	if err != nil {
		return nil, os.ErrInvalid
	}

	isWrite := flag&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC) != 0

	fs.mu.Lock()
	defer fs.mu.Unlock()

	manifest, err := fs.syncer.ManifestSnapshot(ctx)
	if err != nil {
		return nil, err
	}

	if isWrite {
		if rel == "" {
			return nil, os.ErrInvalid
		}
		if isDir, _ := fs.dirExistsLocked(manifest, rel); isDir {
			return nil, os.ErrInvalid
		}
		_, exists := manifest.Files[rel]
		if exists && flag&os.O_EXCL != 0 {
			return nil, os.ErrExist
		}
		if !exists && flag&os.O_CREATE == 0 {
			return nil, os.ErrNotExist
		}

		parent := path.Dir(rel)
		if parent == "." {
			parent = ""
		}
		if parent != "" {
			if ok, _ := fs.dirExistsLocked(manifest, parent); !ok {
				return nil, os.ErrNotExist
			}
		}

		var initial []byte
		if exists && flag&os.O_TRUNC == 0 {
			initial, _, err = fs.syncer.GetBytes(ctx, rel)
			if err != nil {
				return nil, err
			}
		}

		return &davFile{
			fs:       fs,
			ctx:      ctx,
			relPath:  rel,
			writable: true,
			buf:      initial,
			modTime:  time.Now().UTC(),
		}, nil
	}

	// Read-only files stream chunks lazily on demand without buffering full payloads in RAM.
	if rel != "" {
		if entry, ok := manifest.Files[rel]; ok {
			return &davFile{
				fs:        fs,
				ctx:       ctx,
				relPath:   rel,
				streaming: true,
				entry:     entry,
				size:      entry.Size,
				etag:      entryETag(entry),
				modTime:   entryModTime(entry),
			}, nil
		}
	}

	if isDir, mod := fs.dirExistsLocked(manifest, rel); isDir {
		children := fs.listChildrenLocked(manifest, rel)
		displayName := "/"
		if rel != "" {
			displayName = path.Base(rel)
		}
		return &davFile{
			fs:       fs,
			ctx:      ctx,
			relPath:  rel,
			name:     displayName,
			isDir:    true,
			modTime:  mod,
			children: children,
		}, nil
	}

	return nil, os.ErrNotExist
}

// RemoveAll deletes a file or directory subtree from the encrypted vault.
func (fs *VaultFS) RemoveAll(ctx context.Context, name string) error {
	rel, err := normalizeDAVPath(name)
	if err != nil || rel == "" {
		return os.ErrInvalid
	}

	fs.mu.Lock()
	defer fs.mu.Unlock()

	_, err = fs.syncer.DeletePath(ctx, rel)
	return err
}

// Rename moves a file or directory atomically inside manifest.zkv.
func (fs *VaultFS) Rename(ctx context.Context, oldName, newName string) error {
	oldRel, err := normalizeDAVPath(oldName)
	if err != nil || oldRel == "" {
		return os.ErrInvalid
	}
	newRel, err := normalizeDAVPath(newName)
	if err != nil || newRel == "" {
		return os.ErrInvalid
	}

	fs.mu.Lock()
	defer fs.mu.Unlock()

	return fs.syncer.RenamePath(ctx, oldRel, newRel)
}

// listChildrenLocked builds sorted immediate directory entries under parentRel.
func (fs *VaultFS) listChildrenLocked(manifest *truesync.Manifest, parentRel string) []os.FileInfo {
	prefix := ""
	if parentRel != "" {
		prefix = parentRel + "/"
	}

	entries := make(map[string]os.FileInfo)

	for p, entry := range manifest.Files {
		if prefix != "" && !strings.HasPrefix(p, prefix) {
			continue
		}
		rest := strings.TrimPrefix(p, prefix)
		if idx := strings.IndexByte(rest, '/'); idx >= 0 {
			dirName := rest[:idx]
			if _, exists := entries[dirName]; !exists {
				entries[dirName] = &davFileInfo{name: dirName, isDir: true, modTime: entryModTime(entry)}
			}
		} else if rest != "" {
			entries[rest] = entryFileInfo(rest, entry)
		}
	}

	for d, mod := range manifest.Dirs {
		if prefix != "" && !strings.HasPrefix(d, prefix) {
			continue
		}
		rest := strings.TrimPrefix(d, prefix)
		if rest == "" {
			continue
		}
		if idx := strings.IndexByte(rest, '/'); idx >= 0 {
			rest = rest[:idx]
		}
		if _, exists := entries[rest]; !exists {
			if mod.IsZero() {
				mod = time.Now().UTC()
			}
			entries[rest] = &davFileInfo{name: rest, isDir: true, modTime: mod}
		}
	}

	result := make([]os.FileInfo, 0, len(entries))
	for _, info := range entries {
		result = append(result, info)
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].Name() < result[j].Name()
	})
	return result
}

// davFile implements webdav.File using lazy RangeReader streaming for reads and memory buffers for writes.
type davFile struct {
	fs           *VaultFS
	ctx          context.Context
	relPath      string
	name         string
	isDir        bool
	writable     bool
	streaming    bool
	entry        truesync.FileEntry
	rr           *v1.RangeReader
	streamHandle *StreamHandle
	size         int64
	etag         string
	buf          []byte
	pos          int64
	modTime      time.Time
	children     []os.FileInfo
	dirPos       int
	closed       bool
}

func (f *davFile) Read(p []byte) (int, error) {
	if f.isDir {
		return 0, os.ErrInvalid
	}
	if f.streaming {
		if f.closed {
			return 0, os.ErrClosed
		}
		if f.pos >= f.size {
			return 0, io.EOF
		}
		if f.rr == nil {
			rr, err := f.fs.syncer.OpenRangeReader(f.ctx, f.entry)
			if err != nil {
				return 0, err
			}
			if f.pos > 0 {
				if _, err := rr.Seek(f.pos, io.SeekStart); err != nil {
					_ = rr.Close()
					return 0, err
				}
			}
			f.rr = rr
			if f.fs.analytics != nil {
				f.streamHandle = f.fs.analytics.StartStream(f.relPath, "webdav", "decrypt", f.size)
			}
		}
		n, err := f.rr.Read(p)
		f.pos += int64(n)
		if n > 0 && f.streamHandle != nil {
			f.streamHandle.RecordBytes(n)
		}
		return n, err
	}
	if f.pos >= int64(len(f.buf)) {
		return 0, io.EOF
	}
	n := copy(p, f.buf[f.pos:])
	f.pos += int64(n)
	return n, nil
}

func (f *davFile) Write(p []byte) (int, error) {
	if !f.writable || f.isDir {
		return 0, os.ErrPermission
	}
	end := f.pos + int64(len(p))
	if end > int64(len(f.buf)) {
		grown := make([]byte, end)
		copy(grown, f.buf)
		f.buf = grown
	}
	n := copy(f.buf[f.pos:], p)
	f.pos += int64(n)
	f.modTime = time.Now().UTC()
	return n, nil
}

func (f *davFile) Seek(offset int64, whence int) (int64, error) {
	if f.isDir {
		if offset == 0 && whence == io.SeekStart {
			f.dirPos = 0
			return 0, nil
		}
		return 0, os.ErrInvalid
	}

	totalSize := int64(len(f.buf))
	if f.streaming {
		totalSize = f.size
	}

	var next int64
	switch whence {
	case io.SeekStart:
		next = offset
	case io.SeekCurrent:
		next = f.pos + offset
	case io.SeekEnd:
		next = totalSize + offset
	default:
		return 0, os.ErrInvalid
	}
	if next < 0 {
		return 0, os.ErrInvalid
	}
	f.pos = next
	if f.rr != nil {
		if _, err := f.rr.Seek(next, io.SeekStart); err != nil {
			return 0, err
		}
	}
	return f.pos, nil
}

func (f *davFile) Readdir(count int) ([]os.FileInfo, error) {
	if !f.isDir {
		return nil, os.ErrInvalid
	}
	if count <= 0 {
		out := f.children[f.dirPos:]
		f.dirPos = len(f.children)
		return out, nil
	}
	if f.dirPos >= len(f.children) {
		return nil, io.EOF
	}
	end := f.dirPos + count
	if end > len(f.children) {
		end = len(f.children)
	}
	out := f.children[f.dirPos:end]
	f.dirPos = end
	return out, nil
}

func (f *davFile) Stat() (os.FileInfo, error) {
	name := f.name
	if name == "" {
		name = path.Base(f.relPath)
	}
	size := int64(len(f.buf))
	if f.streaming {
		size = f.size
	}
	return &davFileInfo{
		name:    name,
		size:    size,
		isDir:   f.isDir,
		modTime: f.modTime,
		etag:    f.etag,
	}, nil
}

// Close releases active RangeReader resources or commits writable buffers via PutBytes.
func (f *davFile) Close() error {
	if f.closed {
		return nil
	}
	f.closed = true
	if f.streamHandle != nil {
		f.streamHandle.Close()
		f.streamHandle = nil
	}
	if f.rr != nil {
		err := f.rr.Close()
		f.rr = nil
		return err
	}
	if !f.writable {
		return nil
	}

	f.fs.mu.Lock()
	defer f.fs.mu.Unlock()

	_, err := f.fs.syncer.PutBytes(f.ctx, f.relPath, f.buf)
	if err == nil && f.fs.analytics != nil {
		f.fs.analytics.RecordOneShotBytes("encrypt", int64(len(f.buf)))
	}
	return err
}

// davFileInfo implements os.FileInfo and webdav.ETager for vault files and directories.
type davFileInfo struct {
	name    string
	size    int64
	isDir   bool
	modTime time.Time
	etag    string
}

func (i *davFileInfo) Name() string { return i.name }
func (i *davFileInfo) Size() int64  { return i.size }
func (i *davFileInfo) Mode() os.FileMode {
	if i.isDir {
		return os.ModeDir | 0755
	}
	return 0644
}
func (i *davFileInfo) ModTime() time.Time { return i.modTime }
func (i *davFileInfo) IsDir() bool        { return i.isDir }
func (i *davFileInfo) Sys() any           { return nil }

// ETag supplies a content-addressed strong ETag for WebDAV caching and If-Range media seeking.
func (i *davFileInfo) ETag(ctx context.Context) (string, error) {
	if i.etag == "" {
		return "", webdav.ErrNotImplemented
	}
	return i.etag, nil
}

func entryETag(entry truesync.FileEntry) string {
	if entry.SHA256 != "" {
		return `"` + entry.SHA256 + `"`
	}
	if entry.ObjectKey != "" {
		return `"` + entry.ObjectKey + `"`
	}
	return ""
}

func entryModTime(entry truesync.FileEntry) time.Time {
	if !entry.SyncedAt.IsZero() {
		return entry.SyncedAt
	}
	if entry.ModTime > 0 {
		return time.Unix(entry.ModTime, 0).UTC()
	}
	return time.Now().UTC()
}

func entryFileInfo(name string, entry truesync.FileEntry) os.FileInfo {
	return &davFileInfo{
		name:    name,
		size:    entry.Size,
		isDir:   false,
		modTime: entryModTime(entry),
		etag:    entryETag(entry),
	}
}
