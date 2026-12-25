package v1

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"io"
	"sync"

	"github.com/zkvault/vault/internal/engine"
)

const (
	maxTagOverhead   = 32 // 0x02 Dual-Cipher uses two 16-byte AEAD tags
	resultChannelCap = 32 // Prevents worker stalls while serial writer flushes chunks
)

// Size-class buffer pools eliminate repeated multi-MB heap allocations and OS page faults.
var chunkPoolSizes = [...]int{
	64*1024 + maxTagOverhead,
	1*1024*1024 + maxTagOverhead,
	4*1024*1024 + maxTagOverhead,
	8*1024*1024 + maxTagOverhead,
	16*1024*1024 + maxTagOverhead,
}

var chunkPools [len(chunkPoolSizes)]sync.Pool

func acquireChunkBuf(needed int) (*[]byte, int) {
	for i, capSize := range chunkPoolSizes {
		if needed <= capSize {
			if bp, ok := chunkPools[i].Get().(*[]byte); ok && cap(*bp) >= needed {
				return bp, i
			}
			b := make([]byte, capSize)
			return &b, i
		}
	}
	b := make([]byte, needed)
	return &b, -1
}

func releaseChunkBuf(bp *[]byte, bucket int) {
	if bp == nil || bucket < 0 || bucket >= len(chunkPools) {
		return
	}
	chunkPools[bucket].Put(bp)
}

// chunkResult transports an encrypted or decrypted chunk and its pooled backing buffer.
type chunkResult struct {
	index   uint32
	data    []byte
	poolBuf *[]byte
	bucket  int
	err     error
}

// EncryptFile handles the high-level multi-core encryption of a stream.
func EncryptFile(ctx context.Context, masterKey []byte, reader io.Reader, writer io.Writer, originalSize int64, chunkSize uint32, suite uint8, pool *engine.Pool) error {
	if originalSize < 0 {
		return fmt.Errorf("invalid negative original size: %d", originalSize)
	}
	if chunkSize == 0 {
		return fmt.Errorf("chunk size must be greater than zero")
	}
	if suite != CipherAESGCM && suite != CipherDual {
		return fmt.Errorf("unsupported cipher suite: 0x%02x", suite)
	}

	// 1. Generate random file key and salt
	fileKey := make([]byte, 32)
	salt := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, fileKey); err != nil {
		return fmt.Errorf("failed to generate file key: %w", err)
	}
	defer clear(fileKey)

	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return fmt.Errorf("failed to generate file salt: %w", err)
	}

	// 2. Wrap file key with master key (12B nonce + 32B key + 16B tag = 60B)
	wrapNonce := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, wrapNonce); err != nil {
		return fmt.Errorf("failed to generate wrap nonce: %w", err)
	}

	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return err
	}
	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	wrappedKey := aesgcm.Seal(nil, wrapNonce, fileKey, nil)

	var wrappedFinal [60]byte
	copy(wrappedFinal[0:12], wrapNonce)
	copy(wrappedFinal[12:60], wrappedKey)

	// 3. Construct and write header
	header := &Header{
		FormatVersion:  Version,
		CipherSuite:    suite,
		FeatureFlags:   0,
		ChunkSize:      chunkSize,
		OriginalSize:   uint64(originalSize),
		WrappedFileKey: wrappedFinal,
	}
	copy(header.Magic[:], MagicBytes)
	copy(header.Salt[:], salt)

	headerBytes := header.Encode()
	if _, err := writer.Write(headerBytes); err != nil {
		return err
	}

	// 4. Process chunks in parallel and drain cleanly on error to prevent worker deadlocks
	results := make(chan chunkResult, resultChannelCap)
	done := make(chan struct{})

	var writeErr error
	go func() {
		defer close(done)
		expectedIndex := uint32(0)
		pending := make(map[uint32]chunkResult)

		releasePending := func() {
			for k, p := range pending {
				releaseChunkBuf(p.poolBuf, p.bucket)
				delete(pending, k)
			}
		}

		for res := range results {
			if writeErr != nil {
				releaseChunkBuf(res.poolBuf, res.bucket)
				continue
			}
			if res.err != nil {
				writeErr = res.err
				releaseChunkBuf(res.poolBuf, res.bucket)
				releasePending()
				continue
			}

			pending[res.index] = res
			for {
				item, ok := pending[expectedIndex]
				if !ok {
					break
				}
				if _, err := writer.Write(item.data); err != nil {
					writeErr = err
					releaseChunkBuf(item.poolBuf, item.bucket)
					delete(pending, expectedIndex)
					releasePending()
					break
				}
				releaseChunkBuf(item.poolBuf, item.bucket)
				delete(pending, expectedIndex)
				expectedIndex++
			}
		}
		releasePending()
	}()

	// 5. Read into pooled buffers with trailing tag capacity and encrypt in-place
	var readErr error
	chunkIndex := uint32(0)
	totalRead := int64(0)

	for {
		if err := ctx.Err(); err != nil {
			readErr = err
			break
		}

		bp, bucket := acquireChunkBuf(int(chunkSize) + maxTagOverhead)
		buf := (*bp)[:chunkSize]
		n, err := io.ReadFull(reader, buf)
		if n > 0 {
			totalRead += int64(n)
			plaintext := (*bp)[:n]
			isFinal := (err == io.EOF || err == io.ErrUnexpectedEOF || totalRead >= originalSize)

			idx := chunkIndex
			pool.Submit(func() {
				subKey, nonce := DeriveChunkKeyNonce(fileKey, salt, idx, isFinal)
				defer clear(subKey)

				var aad [HeaderSize + 32]byte
				copy(aad[:HeaderSize], headerBytes)
				copy(aad[HeaderSize:], subKey)

				ciphertext, encErr := EncryptChunkInPlace(suite, subKey, nonce, plaintext, aad[:])
				if encErr != nil {
					clear(plaintext)
				}
				results <- chunkResult{index: idx, data: ciphertext, poolBuf: bp, bucket: bucket, err: encErr}
			})
			chunkIndex++
		} else {
			releaseChunkBuf(bp, bucket)
		}

		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
		if err != nil {
			readErr = err
			break
		}
	}

	pool.Wait()
	close(results)
	<-done

	if readErr != nil {
		return readErr
	}
	return writeErr
}

// DecryptFile handles the high-level multi-core decryption of a stream.
func DecryptFile(ctx context.Context, masterKey []byte, reader io.Reader, writer io.Writer, pool *engine.Pool) error {
	// 1. Read, decode, and validate header before allocating or looping
	headerBytes := make([]byte, HeaderSize)
	if _, err := io.ReadFull(reader, headerBytes); err != nil {
		return err
	}
	header, err := DecodeHeader(headerBytes)
	if err != nil {
		return err
	}
	if header.FormatVersion != Version {
		return fmt.Errorf("unsupported ZKV1 format version: %d", header.FormatVersion)
	}
	if header.ChunkSize == 0 {
		return fmt.Errorf("invalid zero chunk size in header")
	}
	if header.CipherSuite != CipherAESGCM && header.CipherSuite != CipherDual {
		return fmt.Errorf("unsupported cipher suite: 0x%02x", header.CipherSuite)
	}

	// 2. Unwrap file key
	wrapNonce := header.WrappedFileKey[0:12]
	wrappedKey := header.WrappedFileKey[12:60]

	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return err
	}
	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	fileKey, err := aesgcm.Open(nil, wrapNonce, wrappedKey, nil)
	if err != nil {
		return fmt.Errorf("failed to unwrap file key: %v (likely wrong master key)", err)
	}
	defer clear(fileKey)

	// 3. Process chunks in parallel, reassemble in order, and zero plaintext buffers before pooling
	results := make(chan chunkResult, resultChannelCap)
	done := make(chan struct{})

	var writeErr error
	go func() {
		defer close(done)
		expectedIndex := uint32(0)
		pending := make(map[uint32]chunkResult)

		releasePlainPending := func() {
			for k, p := range pending {
				clear(p.data)
				releaseChunkBuf(p.poolBuf, p.bucket)
				delete(pending, k)
			}
		}

		for res := range results {
			if writeErr != nil {
				clear(res.data)
				releaseChunkBuf(res.poolBuf, res.bucket)
				continue
			}
			if res.err != nil {
				writeErr = res.err
				clear(res.data)
				releaseChunkBuf(res.poolBuf, res.bucket)
				releasePlainPending()
				continue
			}

			pending[res.index] = res
			for {
				item, ok := pending[expectedIndex]
				if !ok {
					break
				}
				if _, err := writer.Write(item.data); err != nil {
					writeErr = err
					clear(item.data)
					releaseChunkBuf(item.poolBuf, item.bucket)
					delete(pending, expectedIndex)
					releasePlainPending()
					break
				}
				clear(item.data)
				releaseChunkBuf(item.poolBuf, item.bucket)
				delete(pending, expectedIndex)
				expectedIndex++
			}
		}
		releasePlainPending()
	}()

	tagOverhead := 16
	if header.CipherSuite == CipherDual {
		tagOverhead = 32
	}

	var readErr error
	chunkIndex := uint32(0)
	remaining := int64(header.OriginalSize)

	for remaining > 0 {
		if err := ctx.Err(); err != nil {
			readErr = err
			break
		}

		currentPlainSize := uint32(header.ChunkSize)
		if int64(currentPlainSize) > remaining {
			currentPlainSize = uint32(remaining)
		}

		cipherLen := int(currentPlainSize) + tagOverhead
		bp, bucket := acquireChunkBuf(cipherLen)
		cipherBuf := (*bp)[:cipherLen]

		if _, err := io.ReadFull(reader, cipherBuf); err != nil {
			releaseChunkBuf(bp, bucket)
			readErr = err
			break
		}

		idx := chunkIndex
		isFinal := (remaining <= int64(header.ChunkSize))

		pool.Submit(func() {
			subKey, nonce := DeriveChunkKeyNonce(fileKey, header.Salt[:], idx, isFinal)
			defer clear(subKey)

			var aad [HeaderSize + 32]byte
			copy(aad[:HeaderSize], headerBytes)
			copy(aad[HeaderSize:], subKey)

			plaintext, decErr := DecryptChunkInPlace(header.CipherSuite, subKey, nonce, cipherBuf, aad[:])
			if decErr != nil {
				clear(cipherBuf)
			}
			results <- chunkResult{index: idx, data: plaintext, poolBuf: bp, bucket: bucket, err: decErr}
		})

		remaining -= int64(currentPlainSize)
		chunkIndex++
	}

	pool.Wait()
	close(results)
	<-done

	if readErr != nil {
		return readErr
	}
	return writeErr
}
