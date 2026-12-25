package v1

import (
	"container/list"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"fmt"
	"io"
	"sync"
	"time"
)

const (
	maxCachedHeaders    = 256
	maxPrefetchInflight = 4
	chunkLoadTimeout    = 60 * time.Second
)

// ChunkKey uniquely identifies one decrypted chunk belonging to an immutable ZKV1 object.
type ChunkKey struct {
	ObjectKey string
	Index     uint64
}

type cachedHeader struct {
	header      Header
	headerBytes []byte
	fileKey     []byte
	tagOverhead uint64
	numChunks   uint64
}

type cachedChunk struct {
	key   ChunkKey
	plain []byte
}

type inflightChunk struct {
	done chan struct{}
	err  error
}

// ChunkCache provides a bounded-memory LRU cache of unwrapped ZKV1 headers and decrypted chunks
// shared across HTTP Range requests, with singleflight deduplication and Purge() zeroization.
type ChunkCache struct {
	maxBytes int64
	sem      chan struct{}

	purgeMu sync.Mutex

	mu       sync.Mutex
	baseCtx  context.Context
	cancel   context.CancelFunc
	closed   bool
	curBytes int64
	headers  map[string]*cachedHeader
	chunks   map[ChunkKey]*list.Element
	lru      *list.List
	inflight map[ChunkKey]*inflightChunk
	wg       sync.WaitGroup
}

// NewChunkCache creates a shared streaming cache capped at maxBytes of decrypted plaintext.
func NewChunkCache(maxBytes int64) *ChunkCache {
	if maxBytes <= 0 {
		return nil
	}
	baseCtx, cancel := context.WithCancel(context.Background())
	return &ChunkCache{
		maxBytes: maxBytes,
		sem:      make(chan struct{}, maxPrefetchInflight),
		baseCtx:  baseCtx,
		cancel:   cancel,
		headers:  make(map[string]*cachedHeader),
		chunks:   make(map[ChunkKey]*list.Element),
		lru:      list.New(),
		inflight: make(map[ChunkKey]*inflightChunk),
	}
}

// GetOrOpenHeader returns a cached ZKV1 header and unwrapped file key copy, or fetches it once from storage.
func (c *ChunkCache) GetOrOpenHeader(ctx context.Context, objectKey string, masterKey []byte, fetch RangeFetcher) (*Header, []byte, []byte, uint64, uint64, error) {
	if c != nil && objectKey != "" {
		c.mu.Lock()
		if h, ok := c.headers[objectKey]; ok {
			hdrCopy := h.header
			hbCopy := append([]byte(nil), h.headerBytes...)
			fkCopy := append([]byte(nil), h.fileKey...)
			tagOverhead := h.tagOverhead
			numChunks := h.numChunks
			c.mu.Unlock()
			return &hdrCopy, hbCopy, fkCopy, tagOverhead, numChunks, nil
		}
		c.mu.Unlock()
	}

	header, headerBytes, fileKey, tagOverhead, numChunks, err := openZKV1Header(ctx, masterKey, fetch)
	if err != nil {
		return nil, nil, nil, 0, 0, err
	}

	if c != nil && objectKey != "" {
		c.mu.Lock()
		if !c.closed {
			if len(c.headers) >= maxCachedHeaders {
				for k, old := range c.headers {
					clear(old.fileKey)
					delete(c.headers, k)
					break
				}
			}
			c.headers[objectKey] = &cachedHeader{
				header:      *header,
				headerBytes: append([]byte(nil), headerBytes...),
				fileKey:     append([]byte(nil), fileKey...),
				tagOverhead: tagOverhead,
				numChunks:   numChunks,
			}
		}
		c.mu.Unlock()
	}

	return header, headerBytes, fileKey, tagOverhead, numChunks, nil
}

// CopyChunk copies plaintext bytes from key starting at offset into dst, loading and caching the chunk once on miss.
func (c *ChunkCache) CopyChunk(ctx context.Context, key ChunkKey, offset int64, dst []byte, loadFn func(ctx context.Context) ([]byte, error)) (int, error) {
	if c == nil || c.maxBytes <= 0 {
		return 0, fmt.Errorf("chunk cache disabled")
	}

	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}

		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return 0, io.ErrClosedPipe
		}
		if elem, ok := c.chunks[key]; ok {
			entry := elem.Value.(*cachedChunk)
			c.lru.MoveToFront(elem)
			n := copy(dst, entry.plain[offset:])
			c.mu.Unlock()
			return n, nil
		}
		if inf, ok := c.inflight[key]; ok {
			c.mu.Unlock()
			select {
			case <-inf.done:
				if inf.err != nil {
					return 0, inf.err
				}
				continue
			case <-ctx.Done():
				return 0, ctx.Err()
			}
		}

		// Register singleflight loader so concurrent Range requests share this fetch.
		inf := &inflightChunk{done: make(chan struct{})}
		c.inflight[key] = inf
		baseCtx := c.baseCtx
		c.wg.Add(1)
		c.mu.Unlock()

		reqCtx, cancel := context.WithTimeout(baseCtx, chunkLoadTimeout)
		plain, err := loadFn(reqCtx)
		cancel()

		c.mu.Lock()
		delete(c.inflight, key)
		if err != nil {
			inf.err = err
			close(inf.done)
			c.wg.Done()
			c.mu.Unlock()
			return 0, err
		}
		if c.closed || baseCtx.Err() != nil {
			clear(plain)
			inf.err = context.Canceled
			close(inf.done)
			c.wg.Done()
			c.mu.Unlock()
			return 0, context.Canceled
		}

		// Copy to caller while holding c.mu so concurrent LRU eviction can never race on plain.
		n := copy(dst, plain[offset:])
		c.insertLocked(key, plain)
		close(inf.done)
		c.wg.Done()
		c.mu.Unlock()
		return n, nil
	}
}

// PrefetchChunk asynchronously loads a chunk into the cache if not already cached or in-flight.
func (c *ChunkCache) PrefetchChunk(key ChunkKey, loadFn func(ctx context.Context) ([]byte, error)) {
	if c == nil || c.maxBytes <= 0 {
		return
	}

	// Non-blocking concurrency bound so rapid seeks never flood S3 or RAM.
	select {
	case c.sem <- struct{}{}:
	default:
		return
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		<-c.sem
		return
	}
	if _, ok := c.chunks[key]; ok {
		c.mu.Unlock()
		<-c.sem
		return
	}
	if _, ok := c.inflight[key]; ok {
		c.mu.Unlock()
		<-c.sem
		return
	}
	inf := &inflightChunk{done: make(chan struct{})}
	c.inflight[key] = inf
	baseCtx := c.baseCtx
	c.wg.Add(1)
	c.mu.Unlock()

	go func() {
		defer c.wg.Done()
		defer func() { <-c.sem }()

		reqCtx, cancel := context.WithTimeout(baseCtx, chunkLoadTimeout)
		plain, err := loadFn(reqCtx)
		cancel()

		c.mu.Lock()
		delete(c.inflight, key)
		if err != nil {
			inf.err = err
			close(inf.done)
			c.mu.Unlock()
			return
		}
		if c.closed || baseCtx.Err() != nil {
			clear(plain)
			inf.err = context.Canceled
			close(inf.done)
			c.mu.Unlock()
			return
		}
		c.insertLocked(key, plain)
		close(inf.done)
		c.mu.Unlock()
	}()
}

// EvictObject removes and zeroizes cached headers and chunks for a deleted or rotated object.
func (c *ChunkCache) EvictObject(objectKey string) {
	if c == nil || objectKey == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if h, ok := c.headers[objectKey]; ok {
		clear(h.fileKey)
		delete(c.headers, objectKey)
	}
	for k, elem := range c.chunks {
		if k.ObjectKey == objectKey {
			entry := elem.Value.(*cachedChunk)
			c.curBytes -= int64(len(entry.plain))
			clear(entry.plain)
			entry.plain = nil
			c.lru.Remove(elem)
			delete(c.chunks, k)
		}
	}
}

// Purge cancels in-flight prefetches, zeroizes all cached keys and plaintext chunks, and resets the cache.
func (c *ChunkCache) Purge() {
	if c == nil {
		return
	}
	c.purgeMu.Lock()
	defer c.purgeMu.Unlock()

	c.mu.Lock()
	cancel := c.cancel
	c.closed = true
	c.mu.Unlock()

	cancel()
	c.wg.Wait()

	c.mu.Lock()
	for k, elem := range c.chunks {
		entry := elem.Value.(*cachedChunk)
		clear(entry.plain)
		entry.plain = nil
		delete(c.chunks, k)
	}
	c.lru.Init()
	c.curBytes = 0
	for k, h := range c.headers {
		clear(h.fileKey)
		delete(c.headers, k)
	}
	c.baseCtx, c.cancel = context.WithCancel(context.Background())
	c.closed = false
	c.mu.Unlock()
}

func (c *ChunkCache) insertLocked(key ChunkKey, plain []byte) {
	if existing, ok := c.chunks[key]; ok {
		old := existing.Value.(*cachedChunk)
		c.curBytes -= int64(len(old.plain))
		clear(old.plain)
		old.plain = nil
		c.lru.Remove(existing)
		delete(c.chunks, key)
	}

	elem := c.lru.PushFront(&cachedChunk{key: key, plain: plain})
	c.chunks[key] = elem
	c.curBytes += int64(len(plain))

	// Evict least-recently-used chunks while keeping at least the newest entry available for waiters.
	for c.curBytes > c.maxBytes && c.lru.Len() > 1 {
		back := c.lru.Back()
		if back == nil {
			break
		}
		evicted := back.Value.(*cachedChunk)
		c.curBytes -= int64(len(evicted.plain))
		clear(evicted.plain)
		evicted.plain = nil
		c.lru.Remove(back)
		delete(c.chunks, evicted.key)
	}
}

func openZKV1Header(ctx context.Context, masterKey []byte, fetch RangeFetcher) (*Header, []byte, []byte, uint64, uint64, error) {
	rc, err := fetch(ctx, 0, HeaderSize-1)
	if err != nil {
		return nil, nil, nil, 0, 0, fmt.Errorf("failed to fetch ZKV1 header: %w", err)
	}
	headerBytes := make([]byte, HeaderSize)
	_, readErr := io.ReadFull(rc, headerBytes)
	_ = rc.Close()
	if readErr != nil {
		return nil, nil, nil, 0, 0, fmt.Errorf("failed to read ZKV1 header: %w", readErr)
	}

	header, err := DecodeHeader(headerBytes)
	if err != nil {
		return nil, nil, nil, 0, 0, err
	}
	if header.FormatVersion != Version {
		return nil, nil, nil, 0, 0, fmt.Errorf("unsupported ZKV1 format version: %d", header.FormatVersion)
	}
	if header.ChunkSize == 0 {
		return nil, nil, nil, 0, 0, fmt.Errorf("invalid ZKV1 header: chunk size is 0")
	}

	var tagOverhead uint64
	switch header.CipherSuite {
	case CipherAESGCM:
		tagOverhead = 16
	case CipherDual:
		tagOverhead = 32
	default:
		return nil, nil, nil, 0, 0, fmt.Errorf("unsupported cipher suite: 0x%02x", header.CipherSuite)
	}

	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return nil, nil, nil, 0, 0, err
	}
	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, nil, 0, 0, err
	}
	fileKey, err := aesgcm.Open(nil, header.WrappedFileKey[0:12], header.WrappedFileKey[12:60], nil)
	if err != nil {
		return nil, nil, nil, 0, 0, fmt.Errorf("failed to unwrap file key: %w", err)
	}

	var numChunks uint64
	if header.OriginalSize > 0 {
		cs := uint64(header.ChunkSize)
		numChunks = (header.OriginalSize + cs - 1) / cs
	}
	return header, headerBytes, fileKey, tagOverhead, numChunks, nil
}
