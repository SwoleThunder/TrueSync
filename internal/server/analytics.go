package server

import (
	_ "embed"
	"io"
	"net/http"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

//go:embed ui/settings.js
var uiSettingsJS []byte

//go:embed ui/explorer.js
var uiExplorerJS []byte

const analyticsWindowSec = 60

type secondBucket struct {
	unixSec      int64
	decryptBytes int64
	encryptBytes int64
}

// ActiveStreamView is the JSON snapshot of an in-flight encrypted transfer or media stream.
type ActiveStreamView struct {
	ID         uint64  `json:"id"`
	Path       string  `json:"path"`
	Source     string  `json:"source"`
	Direction  string  `json:"direction"`
	Bytes      int64   `json:"bytes"`
	TotalSize  int64   `json:"totalSize"`
	RateMBps   float64 `json:"rateMBps"`
	ElapsedSec float64 `json:"elapsedSec"`
}

// ThroughputPoint represents one second of rolling decrypt/encrypt throughput.
type ThroughputPoint struct {
	Timestamp   int64   `json:"ts"`
	DecryptMBps float64 `json:"decryptMBps"`
	EncryptMBps float64 `json:"encryptMBps"`
}

// AnalyticsSnapshot is returned by GET /api/analytics.
type AnalyticsSnapshot struct {
	UptimeSec           int64              `json:"uptimeSec"`
	ActiveStreamCount   int                `json:"activeStreamCount"`
	ActiveStreams       []ActiveStreamView `json:"activeStreams"`
	LiveDecryptMBps     float64            `json:"liveDecryptMBps"`
	LiveEncryptMBps     float64            `json:"liveEncryptMBps"`
	PeakDecryptMBps     float64            `json:"peakDecryptMBps"`
	PeakEncryptMBps     float64            `json:"peakEncryptMBps"`
	TotalBytesDecrypted int64              `json:"totalBytesDecrypted"`
	TotalBytesEncrypted int64              `json:"totalBytesEncrypted"`
	TotalStreamsServed  int64              `json:"totalStreamsServed"`
	TotalUploadsServed  int64              `json:"totalUploadsServed"`
	History             []ThroughputPoint  `json:"history"`
	Engine              EngineMetrics      `json:"engine"`
}

// EngineMetrics reports runtime crypto engine settings and Go process resource usage.
type EngineMetrics struct {
	CipherSuite     byte    `json:"cipherSuite"`
	Workers         int     `json:"workers"`
	ChunkSizeSmall  uint32  `json:"chunkSizeSmall"`
	ChunkSizeLarge  uint32  `json:"chunkSizeLarge"`
	ReadaheadChunks int     `json:"readaheadChunks"`
	Goroutines      int     `json:"goroutines"`
	HeapAllocMB     float64 `json:"heapAllocMB"`
	Platform        string  `json:"platform"`
}

type activeStream struct {
	id        uint64
	path      string
	source    string
	direction string
	totalSize int64
	startedAt time.Time
	bytes     atomic.Int64
}

// StreamHandle tracks a single active read/write stream until Close is called.
type StreamHandle struct {
	analytics *Analytics
	stream    *activeStream
	closed    atomic.Bool
}

// RecordBytes increments live stream and rolling-window byte counters.
func (h *StreamHandle) RecordBytes(n int) {
	if h == nil || h.analytics == nil || n <= 0 {
		return
	}
	h.stream.bytes.Add(int64(n))
	h.analytics.recordBytes(h.stream.direction, int64(n))
}

// Close removes the stream from the active stream registry.
func (h *StreamHandle) Close() {
	if h == nil || h.analytics == nil {
		return
	}
	if !h.closed.CompareAndSwap(false, true) {
		return
	}
	h.analytics.finishStream(h.stream.id)
}

// Analytics collects real-time streaming, decryption, and encryption throughput metrics.
type Analytics struct {
	startedAt time.Time
	nextID    atomic.Uint64

	totalDecrypted atomic.Int64
	totalEncrypted atomic.Int64
	totalStreams   atomic.Int64
	totalUploads   atomic.Int64

	mu      sync.Mutex
	active  map[uint64]*activeStream
	buckets [analyticsWindowSec]secondBucket
	peakDec float64
	peakEnc float64
}

// NewAnalytics initializes a fresh telemetry collector.
func NewAnalytics() *Analytics {
	return &Analytics{
		startedAt: time.Now().UTC(),
		active:    make(map[uint64]*activeStream),
	}
}

// StartStream registers an active decrypt or encrypt transfer and returns a handle to update/close it.
func (a *Analytics) StartStream(relPath, source, direction string, totalSize int64) *StreamHandle {
	if a == nil {
		return nil
	}
	id := a.nextID.Add(1)
	st := &activeStream{
		id:        id,
		path:      relPath,
		source:    source,
		direction: direction,
		totalSize: totalSize,
		startedAt: time.Now(),
	}
	if direction == "encrypt" {
		a.totalUploads.Add(1)
	} else {
		a.totalStreams.Add(1)
	}

	a.mu.Lock()
	a.active[id] = st
	a.mu.Unlock()

	return &StreamHandle{analytics: a, stream: st}
}

// RecordOneShotBytes records a completed single-buffer transfer (such as a small WebDAV PUT).
func (a *Analytics) RecordOneShotBytes(direction string, n int64) {
	if a == nil || n <= 0 {
		return
	}
	if direction == "encrypt" {
		a.totalUploads.Add(1)
	} else {
		a.totalStreams.Add(1)
	}
	a.recordBytes(direction, n)
}

func (a *Analytics) recordBytes(direction string, n int64) {
	if a == nil || n <= 0 {
		return
	}
	if direction == "encrypt" {
		a.totalEncrypted.Add(n)
	} else {
		a.totalDecrypted.Add(n)
	}

	nowSec := time.Now().Unix()
	slot := int(nowSec % analyticsWindowSec)

	a.mu.Lock()
	b := &a.buckets[slot]
	if b.unixSec != nowSec {
		b.unixSec = nowSec
		b.decryptBytes = 0
		b.encryptBytes = 0
	}
	if direction == "encrypt" {
		b.encryptBytes += n
		rate := float64(b.encryptBytes) / (1024 * 1024)
		if rate > a.peakEnc {
			a.peakEnc = rate
		}
	} else {
		b.decryptBytes += n
		rate := float64(b.decryptBytes) / (1024 * 1024)
		if rate > a.peakDec {
			a.peakDec = rate
		}
	}
	a.mu.Unlock()
}

func (a *Analytics) finishStream(id uint64) {
	if a == nil {
		return
	}
	a.mu.Lock()
	delete(a.active, id)
	a.mu.Unlock()
}

// TrackReadSeeker wraps an io.ReadSeeker (such as v1.RangeReader) to report live decrypt throughput.
func (a *Analytics) TrackReadSeeker(rs io.ReadSeeker, relPath, source string, totalSize int64) (io.ReadSeeker, func()) {
	if a == nil {
		return rs, func() {}
	}
	h := a.StartStream(relPath, source, "decrypt", totalSize)
	return &trackedReadSeeker{ReadSeeker: rs, handle: h}, h.Close
}

type trackedReadSeeker struct {
	io.ReadSeeker
	handle *StreamHandle
}

func (t *trackedReadSeeker) Read(p []byte) (int, error) {
	n, err := t.ReadSeeker.Read(p)
	if n > 0 {
		t.handle.RecordBytes(n)
	}
	return n, err
}

// TrackReader wraps an upload io.Reader to report live encryption throughput.
func (a *Analytics) TrackReader(r io.Reader, relPath, source string, totalSize int64) (io.Reader, func()) {
	if a == nil {
		return r, func() {}
	}
	h := a.StartStream(relPath, source, "encrypt", totalSize)
	return &trackedReader{Reader: r, handle: h}, h.Close
}

type trackedReader struct {
	io.Reader
	handle *StreamHandle
}

func (t *trackedReader) Read(p []byte) (int, error) {
	n, err := t.Reader.Read(p)
	if n > 0 {
		t.handle.RecordBytes(n)
	}
	return n, err
}

// Snapshot builds a point-in-time view of active streams, rolling 60s throughput, and engine stats.
func (a *Analytics) Snapshot(engine EngineMetrics) AnalyticsSnapshot {
	now := time.Now()
	nowSec := now.Unix()

	a.mu.Lock()
	activeViews := make([]ActiveStreamView, 0, len(a.active))
	for _, st := range a.active {
		elapsed := now.Sub(st.startedAt).Seconds()
		if elapsed < 0.05 {
			elapsed = 0.05
		}
		transferred := st.bytes.Load()
		rate := (float64(transferred) / (1024 * 1024)) / elapsed
		activeViews = append(activeViews, ActiveStreamView{
			ID:         st.id,
			Path:       st.path,
			Source:     st.source,
			Direction:  st.direction,
			Bytes:      transferred,
			TotalSize:  st.totalSize,
			RateMBps:   round2(rate),
			ElapsedSec: round2(elapsed),
		})
	}

	// Build chronological 60-second history and compute live 2-second moving average.
	history := make([]ThroughputPoint, analyticsWindowSec)
	var liveDecBytes, liveEncBytes int64
	startSec := nowSec - int64(analyticsWindowSec) + 1
	for i := 0; i < analyticsWindowSec; i++ {
		sec := startSec + int64(i)
		slot := int(((sec % analyticsWindowSec) + analyticsWindowSec) % analyticsWindowSec)
		b := a.buckets[slot]
		var decB, encB int64
		if b.unixSec == sec {
			decB = b.decryptBytes
			encB = b.encryptBytes
		}
		if sec >= nowSec-1 {
			liveDecBytes += decB
			liveEncBytes += encB
		}
		history[i] = ThroughputPoint{
			Timestamp:   sec,
			DecryptMBps: round2(float64(decB) / (1024 * 1024)),
			EncryptMBps: round2(float64(encB) / (1024 * 1024)),
		}
	}

	peakDec := round2(a.peakDec)
	peakEnc := round2(a.peakEnc)
	a.mu.Unlock()

	sort.Slice(activeViews, func(i, j int) bool {
		return activeViews[i].ID > activeViews[j].ID
	})

	return AnalyticsSnapshot{
		UptimeSec:           int64(now.UTC().Sub(a.startedAt).Seconds()),
		ActiveStreamCount:   len(activeViews),
		ActiveStreams:       activeViews,
		LiveDecryptMBps:     round2((float64(liveDecBytes) / (1024 * 1024)) / 2.0),
		LiveEncryptMBps:     round2((float64(liveEncBytes) / (1024 * 1024)) / 2.0),
		PeakDecryptMBps:     peakDec,
		PeakEncryptMBps:     peakEnc,
		TotalBytesDecrypted: a.totalDecrypted.Load(),
		TotalBytesEncrypted: a.totalEncrypted.Load(),
		TotalStreamsServed:  a.totalStreams.Load(),
		TotalUploadsServed:  a.totalUploads.Load(),
		History:             history,
		Engine:              engine,
	}
}

func round2(v float64) float64 {
	return float64(int64(v*100+0.5)) / 100
}

func (s *Server) registerAnalyticsRoutes(mux *http.ServeMux) {
	vaultRoute := func(h http.HandlerFunc) http.Handler {
		return s.authMiddleware(s.requireUnlocked(h))
	}
	mux.Handle("/api/analytics", vaultRoute(s.handleAnalytics))
	mux.Handle("/assets/settings.js", s.authMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		_, _ = w.Write(uiSettingsJS)
	})))
	mux.Handle("/assets/explorer.js", s.authMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		_, _ = w.Write(uiExplorerJS)
	})))
}

func (s *Server) handleAnalytics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	workers := s.cfg.MaxWorkers
	if workers <= 0 {
		workers = runtime.NumCPU()
	}
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)

	eng := EngineMetrics{
		CipherSuite:     s.cfg.DefaultCipherSuite,
		Workers:         workers,
		ChunkSizeSmall:  s.cfg.ChunkSizeSmall,
		ChunkSizeLarge:  s.cfg.ChunkSizeLarge,
		ReadaheadChunks: s.cfg.StreamReadaheadChunks,
		Goroutines:      runtime.NumGoroutine(),
		HeapAllocMB:     round2(float64(mem.HeapAlloc) / (1024 * 1024)),
		Platform:        runtime.GOOS + "/" + runtime.GOARCH,
	}

	writeJSON(w, http.StatusOK, s.analytics.Snapshot(eng))
}
