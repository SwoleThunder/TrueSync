package v1

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"io"

	"github.com/zkvault/vault/internal/engine"
)

// EncryptFile handles the high-level multi-core encryption of a stream.
func EncryptFile(ctx context.Context, masterKey []byte, reader io.Reader, writer io.Writer, originalSize int64, chunkSize uint32, suite uint8, pool *engine.Pool) error {
	// 1. Generate random file key and salt
	fileKey := make([]byte, 32)
	salt := make([]byte, 32)
	io.ReadFull(rand.Reader, fileKey)
	io.ReadFull(rand.Reader, salt)

	// 2. Wrap file key with master key
	// In v1, we use AES-GCM for wrapping. 12 byte nonce + 16 byte tag = 28 byte overhead + 32 byte key = 60 bytes.
	wrapNonce := make([]byte, 12)
	io.ReadFull(rand.Reader, wrapNonce)

	block, _ := aes.NewCipher(masterKey)
	aesgcm, _ := cipher.NewGCM(block)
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

	// 4. Process chunks in parallel
	results := make(chan chunkResult)
	done := make(chan struct{})

	// Serial writer goroutine reorders parallel chunk outputs before writing
	var writeErr error
	go func() {
		defer close(done)
		expectedIndex := uint32(0)
		pending := make(map[uint32][]byte)

		for res := range results {
			if res.err != nil {
				writeErr = res.err
				return
			}
			pending[res.index] = res.data
			for {
				if data, ok := pending[expectedIndex]; ok {
					if _, err := writer.Write(data); err != nil {
						writeErr = err
						return
					}
					delete(pending, expectedIndex)
					expectedIndex++
				} else {
					break
				}
			}
		}
	}()

	// Read and submit chunk encryption tasks to the worker pool
	chunkIndex := uint32(0)
	totalRead := int64(0)
	for {
		buf := make([]byte, chunkSize)
		n, err := io.ReadFull(reader, buf)
		if n > 0 {
			totalRead += int64(n)
			plaintext := buf[:n]
			isFinal := (err == io.EOF || err == io.ErrUnexpectedEOF || totalRead >= originalSize)

			idx := chunkIndex
			pool.Submit(func() {
				subKey, nonce := DeriveChunkKeyNonce(fileKey, salt[:], idx, isFinal)
				// AAD for chunk includes header and chunk metadata
				aad := append(headerBytes, subKey...)

				ciphertext, encErr := EncryptChunk(suite, subKey, nonce, plaintext, aad)
				results <- chunkResult{index: idx, data: ciphertext, err: encErr}
			})
			chunkIndex++
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
		if err != nil {
			return err
		}
	}

	pool.Wait()
	close(results)
	<-done

	return writeErr
}

// chunkResult transports an encrypted or decrypted chunk back to the ordered writer.
type chunkResult struct {
	index uint32
	data  []byte
	err   error
}

// DecryptFile handles the high-level multi-core decryption of a stream.
func DecryptFile(ctx context.Context, masterKey []byte, reader io.Reader, writer io.Writer, pool *engine.Pool) error {
	// 1. Read and decode header
	headerBytes := make([]byte, HeaderSize)
	if _, err := io.ReadFull(reader, headerBytes); err != nil {
		return err
	}
	header, err := DecodeHeader(headerBytes)
	if err != nil {
		return err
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

	// 3. Process chunks in parallel and reassemble in order
	results := make(chan chunkResult)
	done := make(chan struct{})

	var writeErr error
	go func() {
		defer close(done)
		expectedIndex := uint32(0)
		pending := make(map[uint32][]byte)

		for res := range results {
			if res.err != nil {
				writeErr = res.err
				return
			}
			pending[res.index] = res.data
			for {
				if data, ok := pending[expectedIndex]; ok {
					if _, err := writer.Write(data); err != nil {
						writeErr = err
						return
					}
					delete(pending, expectedIndex)
					expectedIndex++
				} else {
					break
				}
			}
		}
	}()

	chunkIndex := uint32(0)
	remaining := int64(header.OriginalSize)

	for remaining > 0 {
		// Calculate expected ciphertext size for this chunk
		// AES-GCM and XChaCha20-Poly1305 both have 16-byte tag
		currentPlainSize := uint32(header.ChunkSize)
		if int64(currentPlainSize) > remaining {
			currentPlainSize = uint32(remaining)
		}

		tagOverhead := 16
		if header.CipherSuite == CipherDual {
			tagOverhead = 32 // Two layers
		}

		cipherBuf := make([]byte, int(currentPlainSize)+tagOverhead)
		if _, err := io.ReadFull(reader, cipherBuf); err != nil {
			return err
		}

		idx := chunkIndex
		isFinal := (remaining <= int64(header.ChunkSize))

		pool.Submit(func() {
			subKey, nonce := DeriveChunkKeyNonce(fileKey, header.Salt[:], idx, isFinal)
			aad := append(headerBytes, subKey...)

			plaintext, decErr := DecryptChunk(header.CipherSuite, subKey, nonce, cipherBuf, aad)
			results <- chunkResult{index: idx, data: plaintext, err: decErr}
		})

		remaining -= int64(currentPlainSize)
		chunkIndex++
	}

	pool.Wait()
	close(results)
	<-done

	return writeErr
}
