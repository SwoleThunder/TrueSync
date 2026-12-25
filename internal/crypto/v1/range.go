package v1

import (
	"context"
	"fmt"
	"io"
	"sync"
)

const sequentialPrefetchThreshold = 512 * 1024 // Engage read-ahead only once sequential streaming starts

// RangeFetcher retrieves an inclusive byte range [start, end] from an encrypted ZKV1 object.
type RangeFetcher func(ctx context.Context, start, end int64) (io.ReadCloser, error)

// chunkSlot tracks an in-flight or completed chunk decryption for uncached readers.
type chunkSlot struct {
	ready chan struct{}
	plain []byte
	err   error
}

// RangeReader provides authenticated random-access io.ReadSeeker over a ZKV1 ciphertext object
// with optional shared LRU chunk caching and lazy sequential read-ahead.
type RangeReader struct {
	cancelCtx   context.Context
	cancel      context.CancelFunc
	fetch       RangeFetcher
	objectKey   string
	cache       *ChunkCache
	header      *Header
	headerBytes []byte
	fileKey     []byte
	tagOverhead uint64
	numChunks   uint64

	mu           sync.Mutex
	pos          int64
	readahead    int
	seqBytes     int64
	lastChunkIdx uint64
	hasReadChunk bool
	slots        map[uint64]*chunkSlot
	closed       bool
	wg           sync.WaitGroup
}

// OpenRangeReader reads the 112-byte ZKV1 header, unwraps the file key, and prepares seekable chunk reads.
func OpenRangeReader(ctx context.Context, masterKey []byte, fetch RangeFetcher) (*RangeReader, error) {
	return OpenRangeReaderWithCache(ctx, masterKey, "", nil, fetch)
}

// OpenRangeReaderWithCache opens a RangeReader backed by an optional shared ChunkCache for instant Range hits.
func OpenRangeReaderWithCache(ctx context.Context, masterKey []byte, objectKey string, cache *ChunkCache, fetch RangeFetcher) (*RangeReader, error) {
	header, headerBytes, fileKey, tagOverhead, numChunks, err := cache.GetOrOpenHeader(ctx, objectKey, masterKey, fetch)
	if err != nil {
		return nil, err
	}

	cancelCtx, cancel := context.WithCancel(ctx)
	return &RangeReader{
		cancelCtx:   cancelCtx,
		cancel:      cancel,
		fetch:       fetch,
		objectKey:   objectKey,
		cache:       cache,
		header:      header,
		headerBytes: headerBytes,
		fileKey:     fileKey,
		tagOverhead: tagOverhead,
		numChunks:   numChunks,
		slots:       make(map[uint64]*chunkSlot),
	}, nil
}

// SetReadahead configures how many sequential chunks ahead of the current cursor are prefetched.
// Values <= 0 disable background prefetching (single-chunk on-demand mode).
func (r *RangeReader) SetReadahead(chunks int) {
	if chunks < 0 {
		chunks = 0
	}
	r.mu.Lock()
	r.readahead = chunks
	r.mu.Unlock()
}

// Size returns the authenticated original plaintext byte length from the ZKV1 header.
func (r *RangeReader) Size() int64 {
	return int64(r.header.OriginalSize)
}

// Header returns the parsed ZKV1 header metadata.
func (r *RangeReader) Header() Header {
	return *r.header
}

// Seek moves the plaintext read cursor without fetching any chunk data.
func (r *RangeReader) Seek(offset int64, whence int) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	var target int64
	switch whence {
	case io.SeekStart:
		target = offset
	case io.SeekCurrent:
		target = r.pos + offset
	case io.SeekEnd:
		target = int64(r.header.OriginalSize) + offset
	default:
		return 0, fmt.Errorf("invalid seek whence: %d", whence)
	}
	if target < 0 {
		return 0, fmt.Errorf("negative seek position: %d", target)
	}

	if target != r.pos {
		r.seqBytes = 0
		r.hasReadChunk = false
	}
	r.pos = target
	return r.pos, nil
}

// Read decrypts the chunk containing the current cursor (with lazy sequential read-ahead) and copies into p.
func (r *RangeReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	if r.cache != nil && r.objectKey != "" {
		return r.readCached(p)
	}

	origSize := int64(r.header.OriginalSize)
	chunkSize := int64(r.header.ChunkSize)

	for {
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			return 0, io.ErrClosedPipe
		}
		if r.pos >= origSize {
			r.mu.Unlock()
			return 0, io.EOF
		}

		chunkIdx := uint64(r.pos / chunkSize)
		offsetInChunk := r.pos % chunkSize
		shouldPrefetch := r.shouldPrefetchLocked(chunkIdx)

		slot := r.ensureSlotLocked(chunkIdx)
		if shouldPrefetch {
			r.schedulePrefetchLocked(chunkIdx)
		}
		r.evictOutsideWindowLocked(chunkIdx)
		r.mu.Unlock()

		select {
		case <-slot.ready:
		case <-r.cancelCtx.Done():
			return 0, r.cancelCtx.Err()
		}

		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			return 0, io.ErrClosedPipe
		}
		if slot.err != nil {
			if r.slots[chunkIdx] == slot {
				delete(r.slots, chunkIdx)
			}
			err := slot.err
			r.mu.Unlock()
			return 0, err
		}
		if r.slots[chunkIdx] != slot {
			r.mu.Unlock()
			continue
		}

		n := copy(p, slot.plain[offsetInChunk:])
		r.pos += int64(n)
		r.seqBytes += int64(n)
		r.lastChunkIdx = chunkIdx
		r.hasReadChunk = true
		r.mu.Unlock()
		return n, nil
	}
}

// readCached serves bytes directly from the shared ChunkCache with zero cross-request re-fetching.
func (r *RangeReader) readCached(p []byte) (int, error) {
	origSize := int64(r.header.OriginalSize)
	chunkSize := int64(r.header.ChunkSize)

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return 0, io.ErrClosedPipe
	}
	if r.pos >= origSize {
		r.mu.Unlock()
		return 0, io.EOF
	}
	chunkIdx := uint64(r.pos / chunkSize)
	offsetInChunk := r.pos % chunkSize
	shouldPrefetch := r.shouldPrefetchLocked(chunkIdx)
	readahead := r.readahead
	keyCopy := append([]byte(nil), r.fileKey...)
	r.mu.Unlock()

	defer clear(keyCopy)

	if shouldPrefetch && readahead > 0 && r.numChunks > 0 {
		r.prefetchIntoCache(chunkIdx, readahead, keyCopy)
	}

	key := ChunkKey{ObjectKey: r.objectKey, Index: chunkIdx}
	n, err := r.cache.CopyChunk(r.cancelCtx, key, offsetInChunk, p, func(loadCtx context.Context) ([]byte, error) {
		return decryptSingleChunk(loadCtx, r.fetch, r.header, r.headerBytes, keyCopy, r.tagOverhead, r.numChunks, chunkIdx)
	})
	if err != nil {
		return 0, err
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return 0, io.ErrClosedPipe
	}
	r.pos += int64(n)
	r.seqBytes += int64(n)
	r.lastChunkIdx = chunkIdx
	r.hasReadChunk = true
	r.mu.Unlock()
	return n, nil
}

func (r *RangeReader) prefetchIntoCache(currentIdx uint64, readahead int, fileKey []byte) {
	limit := currentIdx + uint64(readahead)
	if limit >= r.numChunks {
		limit = r.numChunks - 1
	}
	hdr := *r.header
	hdrBytes := r.headerBytes
	tagOverhead := r.tagOverhead
	numChunks := r.numChunks
	fetch := r.fetch

	for next := currentIdx + 1; next <= limit; next++ {
		nextIdx := next
		pk := ChunkKey{ObjectKey: r.objectKey, Index: nextIdx}
		// Copy fileKey per prefetch task so RangeReader.Close() can zero its own key immediately.
		kCopy := append([]byte(nil), fileKey...)
		r.cache.PrefetchChunk(pk, func(loadCtx context.Context) ([]byte, error) {
			defer clear(kCopy)
			return decryptSingleChunk(loadCtx, fetch, &hdr, hdrBytes, kCopy, tagOverhead, numChunks, nextIdx)
		})
	}
}

// shouldPrefetchLocked delays background prefetching until sequential streaming is detected.
func (r *RangeReader) shouldPrefetchLocked(chunkIdx uint64) bool {
	if r.readahead <= 0 {
		return false
	}
	return r.seqBytes >= sequentialPrefetchThreshold || (r.hasReadChunk && chunkIdx == r.lastChunkIdx+1)
}

// WriteRange seeks to offset and streams up to length decrypted bytes (or until EOF if length < 0) into dst.
func (r *RangeReader) WriteRange(offset, length int64, dst io.Writer) (int64, error) {
	if _, err := r.Seek(offset, io.SeekStart); err != nil {
		return 0, err
	}
	if length < 0 {
		return io.Copy(dst, r)
	}
	return io.CopyN(dst, r, length)
}

// Close cancels in-flight uncached prefetches, waits for them to exit, and wipes reader-local key material.
func (r *RangeReader) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	cancel := r.cancel
	r.mu.Unlock()

	cancel()
	r.wg.Wait()

	r.mu.Lock()
	clear(r.fileKey)
	for idx, slot := range r.slots {
		clear(slot.plain)
		slot.plain = nil
		delete(r.slots, idx)
	}
	r.mu.Unlock()
	return nil
}

// ensureSlotLocked returns an existing slot for idx or starts a new background fetch+decrypt.
func (r *RangeReader) ensureSlotLocked(idx uint64) *chunkSlot {
	if slot, ok := r.slots[idx]; ok {
		return slot
	}
	slot := &chunkSlot{ready: make(chan struct{})}
	r.slots[idx] = slot
	r.wg.Add(1)
	go r.fetchAndDecrypt(idx, slot)
	return slot
}

// schedulePrefetchLocked queues up to r.readahead sequential chunks past currentIdx.
func (r *RangeReader) schedulePrefetchLocked(currentIdx uint64) {
	if r.readahead <= 0 || r.numChunks == 0 {
		return
	}
	limit := currentIdx + uint64(r.readahead)
	if limit >= r.numChunks {
		limit = r.numChunks - 1
	}
	for next := currentIdx + 1; next <= limit; next++ {
		r.ensureSlotLocked(next)
	}
}

// evictOutsideWindowLocked keeps memory strictly bounded to [currentIdx, currentIdx+readahead].
func (r *RangeReader) evictOutsideWindowLocked(currentIdx uint64) {
	maxKeep := currentIdx + uint64(r.readahead)
	for idx, slot := range r.slots {
		if idx < currentIdx || idx > maxKeep {
			delete(r.slots, idx)
			select {
			case <-slot.ready:
				clear(slot.plain)
				slot.plain = nil
			default:
			}
		}
	}
}

// fetchAndDecrypt retrieves one encrypted chunk over RangeFetcher and authenticates it.
func (r *RangeReader) fetchAndDecrypt(idx uint64, slot *chunkSlot) {
	defer r.wg.Done()

	plain, err := decryptSingleChunk(r.cancelCtx, r.fetch, r.header, r.headerBytes, r.fileKey, r.tagOverhead, r.numChunks, idx)

	r.mu.Lock()
	if r.closed || r.slots[idx] != slot {
		clear(plain)
		slot.err = err
		close(slot.ready)
		r.mu.Unlock()
		return
	}
	slot.plain = plain
	slot.err = err
	close(slot.ready)
	r.mu.Unlock()
}

// decryptSingleChunk fetches and decrypts a single ZKV1 chunk in-place without holding any locks.
func decryptSingleChunk(
	ctx context.Context,
	fetch RangeFetcher,
	header *Header,
	headerBytes []byte,
	fileKey []byte,
	tagOverhead uint64,
	numChunks uint64,
	idx uint64,
) ([]byte, error) {
	if idx >= numChunks {
		return nil, io.EOF
	}

	chunkSize := uint64(header.ChunkSize)
	isFinal := idx == numChunks-1

	plainStart := idx * chunkSize
	plainLen := chunkSize
	if isFinal {
		plainLen = header.OriginalSize - plainStart
	}

	encChunkStride := chunkSize + tagOverhead
	encStart := uint64(HeaderSize) + idx*encChunkStride
	encLen := plainLen + tagOverhead
	encEnd := encStart + encLen - 1

	rc, err := fetch(ctx, int64(encStart), int64(encEnd))
	if err != nil {
		return nil, fmt.Errorf("failed to fetch encrypted chunk %d: %w", idx, err)
	}

	cipherBuf := make([]byte, encLen)
	_, readErr := io.ReadFull(rc, cipherBuf)
	_ = rc.Close()
	if readErr != nil {
		return nil, fmt.Errorf("failed to read encrypted chunk %d: %w", idx, readErr)
	}

	subKey, nonce := DeriveChunkKeyNonce(fileKey, header.Salt[:], uint32(idx), isFinal)
	aad := make([]byte, 0, len(headerBytes)+len(subKey))
	aad = append(aad, headerBytes...)
	aad = append(aad, subKey...)

	plain, err := DecryptChunkInPlace(header.CipherSuite, subKey, nonce, cipherBuf, aad)
	if err != nil {
		clear(cipherBuf)
		return nil, fmt.Errorf("chunk %d authentication failed: %w", idx, err)
	}
	return plain, nil
}
