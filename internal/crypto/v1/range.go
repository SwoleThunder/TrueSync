package v1

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"fmt"
	"io"
	"sync"
)

// RangeFetcher retrieves an inclusive byte range [start, end] from an encrypted ZKV1 object.
type RangeFetcher func(ctx context.Context, start, end int64) (io.ReadCloser, error)

// chunkSlot tracks an in-flight or completed chunk decryption.
type chunkSlot struct {
	ready chan struct{}
	plain []byte
	err   error
}

// RangeReader provides authenticated random-access io.ReadSeeker over a ZKV1 ciphertext object
// with optional bounded background read-ahead for high-bitrate streaming.
type RangeReader struct {
	cancelCtx   context.Context
	cancel      context.CancelFunc
	fetch       RangeFetcher
	header      *Header
	headerBytes []byte
	fileKey     []byte
	tagOverhead uint64
	numChunks   uint64

	mu        sync.Mutex
	pos       int64
	readahead int
	slots     map[uint64]*chunkSlot
	closed    bool
	wg        sync.WaitGroup
}

// OpenRangeReader reads the 112-byte ZKV1 header, unwraps the file key, and prepares seekable chunk reads.
func OpenRangeReader(ctx context.Context, masterKey []byte, fetch RangeFetcher) (*RangeReader, error) {
	rc, err := fetch(ctx, 0, HeaderSize-1)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch ZKV1 header: %w", err)
	}
	headerBytes := make([]byte, HeaderSize)
	_, readErr := io.ReadFull(rc, headerBytes)
	_ = rc.Close()
	if readErr != nil {
		return nil, fmt.Errorf("failed to read ZKV1 header: %w", readErr)
	}

	header, err := DecodeHeader(headerBytes)
	if err != nil {
		return nil, err
	}
	if header.FormatVersion != Version {
		return nil, fmt.Errorf("unsupported ZKV1 format version: %d", header.FormatVersion)
	}
	if header.ChunkSize == 0 {
		return nil, fmt.Errorf("invalid ZKV1 header: chunk size is 0")
	}

	var tagOverhead uint64
	switch header.CipherSuite {
	case CipherAESGCM:
		tagOverhead = 16
	case CipherDual:
		tagOverhead = 32
	default:
		return nil, fmt.Errorf("unsupported cipher suite: 0x%02x", header.CipherSuite)
	}

	// Unwrap the 32-byte per-file key using AES-256-GCM.
	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return nil, err
	}
	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	fileKey, err := aesgcm.Open(nil, header.WrappedFileKey[0:12], header.WrappedFileKey[12:60], nil)
	if err != nil {
		return nil, fmt.Errorf("failed to unwrap file key: %w", err)
	}

	var numChunks uint64
	if header.OriginalSize > 0 {
		cs := uint64(header.ChunkSize)
		numChunks = (header.OriginalSize + cs - 1) / cs
	}

	cancelCtx, cancel := context.WithCancel(ctx)
	return &RangeReader{
		cancelCtx:   cancelCtx,
		cancel:      cancel,
		fetch:       fetch,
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

	r.pos = target
	return r.pos, nil
}

// Read decrypts the chunk containing the current cursor (prefetching upcoming chunks if enabled)
// and copies plaintext into p.
func (r *RangeReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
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

		slot := r.ensureSlotLocked(chunkIdx)
		r.schedulePrefetchLocked(chunkIdx)
		r.evictOutsideWindowLocked(chunkIdx)
		r.mu.Unlock()

		// Wait outside the mutex so parallel prefetch goroutines and cancels proceed freely.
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
		// If a concurrent reader evicted this slot while we waited, retry cleanly.
		if r.slots[chunkIdx] != slot {
			r.mu.Unlock()
			continue
		}

		n := copy(p, slot.plain[offsetInChunk:])
		r.pos += int64(n)
		r.mu.Unlock()
		return n, nil
	}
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

// Close cancels in-flight prefetches, waits for them to exit, and wipes keys and cached plaintext.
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
				// Still in-flight; fetchAndDecrypt will zeroize plaintext upon completion.
			}
		}
	}
}

// fetchAndDecrypt retrieves one encrypted chunk over RangeFetcher and authenticates it.
func (r *RangeReader) fetchAndDecrypt(idx uint64, slot *chunkSlot) {
	defer r.wg.Done()

	plain, err := r.decryptSingleChunk(idx)

	r.mu.Lock()
	if r.closed || r.slots[idx] != slot {
		// Evicted or closed while in-flight; wipe plaintext immediately.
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

// decryptSingleChunk fetches and decrypts a single ZKV1 chunk without holding r.mu.
func (r *RangeReader) decryptSingleChunk(idx uint64) ([]byte, error) {
	if idx >= r.numChunks {
		return nil, io.EOF
	}

	chunkSize := uint64(r.header.ChunkSize)
	isFinal := idx == r.numChunks-1

	plainStart := idx * chunkSize
	plainLen := chunkSize
	if isFinal {
		plainLen = r.header.OriginalSize - plainStart
	}

	encChunkStride := chunkSize + r.tagOverhead
	encStart := uint64(HeaderSize) + idx*encChunkStride
	encLen := plainLen + r.tagOverhead
	encEnd := encStart + encLen - 1

	rc, err := r.fetch(r.cancelCtx, int64(encStart), int64(encEnd))
	if err != nil {
		return nil, fmt.Errorf("failed to fetch encrypted chunk %d: %w", idx, err)
	}

	cipherBuf := make([]byte, encLen)
	_, readErr := io.ReadFull(rc, cipherBuf)
	_ = rc.Close()
	if readErr != nil {
		return nil, fmt.Errorf("failed to read encrypted chunk %d: %w", idx, readErr)
	}

	subKey, nonce := DeriveChunkKeyNonce(r.fileKey, r.header.Salt[:], uint32(idx), isFinal)
	aad := make([]byte, 0, len(r.headerBytes)+len(subKey))
	aad = append(aad, r.headerBytes...)
	aad = append(aad, subKey...)

	plain, err := DecryptChunk(r.header.CipherSuite, subKey, nonce, cipherBuf, aad)
	if err != nil {
		return nil, fmt.Errorf("chunk %d authentication failed: %w", idx, err)
	}
	return plain, nil
}
