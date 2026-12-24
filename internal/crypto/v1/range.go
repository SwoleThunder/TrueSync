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

// RangeReader provides authenticated random-access io.ReadSeeker over a ZKV1 ciphertext object.
type RangeReader struct {
	ctx          context.Context
	fetch        RangeFetcher
	header       *Header
	headerBytes  []byte
	fileKey      []byte
	tagOverhead  uint64
	numChunks    uint64
	pos          int64
	mu           sync.Mutex
	cachedIdx    int64
	cachedPlain  []byte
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

	return &RangeReader{
		ctx:         ctx,
		fetch:       fetch,
		header:      header,
		headerBytes: headerBytes,
		fileKey:     fileKey,
		tagOverhead: tagOverhead,
		numChunks:   numChunks,
		cachedIdx:   -1,
	}, nil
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

// Read decrypts only the chunk containing the current cursor and copies plaintext into p.
func (r *RangeReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	origSize := int64(r.header.OriginalSize)
	if r.pos >= origSize {
		return 0, io.EOF
	}

	chunkSize := int64(r.header.ChunkSize)
	chunkIdx := r.pos / chunkSize
	offsetInChunk := r.pos % chunkSize

	plainChunk, err := r.loadChunkLocked(uint64(chunkIdx))
	if err != nil {
		return 0, err
	}

	n := copy(p, plainChunk[offsetInChunk:])
	r.pos += int64(n)
	return n, nil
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

// Close wipes sensitive key material and cached plaintext from memory.
func (r *RangeReader) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()

	clear(r.fileKey)
	clear(r.cachedPlain)
	r.cachedPlain = nil
	r.cachedIdx = -1
	return nil
}

// loadChunkLocked fetches and authenticates a single chunk, returning the cached copy on repeat hits.
func (r *RangeReader) loadChunkLocked(idx uint64) ([]byte, error) {
	if int64(idx) == r.cachedIdx && r.cachedPlain != nil {
		return r.cachedPlain, nil
	}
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

	rc, err := r.fetch(r.ctx, int64(encStart), int64(encEnd))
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

	// Wipe previous cached plaintext before swapping to the newly decrypted chunk.
	clear(r.cachedPlain)
	r.cachedIdx = int64(idx)
	r.cachedPlain = plain
	return plain, nil
}
