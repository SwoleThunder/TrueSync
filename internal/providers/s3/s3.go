package s3

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/zkvault/vault/internal/providers"
)

// S3Provider implements providers.Provider and providers.ConditionalPutter against any S3-compatible store.
type S3Provider struct {
	client *minio.Client
	bucket string
}

// NewS3Provider connects to an S3-compatible endpoint and ensures the target bucket exists.
func NewS3Provider(ctx context.Context, endpoint, bucket, region, accessKey, secretKey string, useSSL bool) (*S3Provider, error) {
	if endpoint == "" || bucket == "" {
		return nil, fmt.Errorf("S3_ENDPOINT and S3_BUCKET must be configured")
	}

	opts := &minio.Options{
		Creds:  credentials.NewStaticV4(accessKey, secretKey, ""),
		Secure: useSSL,
		Region: region,
	}
	if tr, err := minio.DefaultTransport(useSSL); err == nil {
		// Keep a warm pool of persistent connections with large buffers for rapid video Range requests.
		tr.MaxIdleConns = 100
		tr.MaxIdleConnsPerHost = 32
		tr.MaxConnsPerHost = 64
		tr.IdleConnTimeout = 90 * time.Second
		tr.ReadBufferSize = 256 * 1024
		tr.WriteBufferSize = 256 * 1024
		tr.DisableCompression = true
		opts.Transport = tr
	}

	client, err := minio.New(endpoint, opts)
	if err != nil {
		return nil, fmt.Errorf("failed to create S3 client: %w", err)
	}

	// Ensure bucket exists so local RustFS/MinIO and fresh cloud buckets work plug-and-play.
	exists, err := client.BucketExists(ctx, bucket)
	if err != nil {
		return nil, fmt.Errorf("failed to check S3 bucket %q: %w", bucket, err)
	}
	if !exists {
		if err := client.MakeBucket(ctx, bucket, minio.MakeBucketOptions{Region: region}); err != nil {
			return nil, fmt.Errorf("failed to create S3 bucket %q: %w", bucket, err)
		}
	}

	return &S3Provider{
		client: client,
		bucket: bucket,
	}, nil
}

// Put streams an encrypted object to the configured S3 bucket.
func (p *S3Provider) Put(ctx context.Context, key string, reader io.Reader, size int64) error {
	_, err := p.client.PutObject(ctx, p.bucket, key, reader, size, minio.PutObjectOptions{
		ContentType: "application/octet-stream",
	})
	return err
}

// PutIfMatch performs an S3 conditional PutObject using If-Match (existing object) or If-None-Match: * (new object).
func (p *S3Provider) PutIfMatch(ctx context.Context, key string, reader io.Reader, size int64, expectedETag string) (string, error) {
	opts := minio.PutObjectOptions{
		ContentType: "application/octet-stream",
	}
	expected := strings.Trim(expectedETag, `"`)
	if expected == "" {
		opts.SetMatchETagExcept("*")
	} else {
		opts.SetMatchETag(expected)
	}

	info, err := p.client.PutObject(ctx, p.bucket, key, reader, size, opts)
	if err != nil {
		errResp := minio.ToErrorResponse(err)
		if errResp.StatusCode == http.StatusPreconditionFailed ||
			errResp.StatusCode == http.StatusConflict ||
			errResp.Code == "PreconditionFailed" ||
			errResp.Code == "ConditionalRequestConflict" {
			return "", fmt.Errorf("%w: %v", providers.ErrPreconditionFailed, err)
		}
		if errResp.StatusCode == http.StatusNotImplemented || errResp.Code == "NotImplemented" {
			return "", fmt.Errorf("%w: %v", providers.ErrNotSupported, err)
		}
		return "", err
	}
	return strings.Trim(info.ETag, `"`), nil
}

// Get opens an encrypted object stream from S3.
func (p *S3Provider) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	obj, err := p.client.GetObject(ctx, p.bucket, key, minio.GetObjectOptions{})
	if err != nil {
		return nil, wrapS3NotFound(err)
	}
	return obj, nil
}

// GetRange opens an inclusive byte range of an object from S3.
func (p *S3Provider) GetRange(ctx context.Context, key string, start, end int64) (io.ReadCloser, error) {
	opts := minio.GetObjectOptions{}
	if err := opts.SetRange(start, end); err != nil {
		return nil, err
	}
	obj, err := p.client.GetObject(ctx, p.bucket, key, opts)
	if err != nil {
		return nil, wrapS3NotFound(err)
	}
	return obj, nil
}

// List recursively returns all object keys matching prefix.
func (p *S3Provider) List(ctx context.Context, prefix string) ([]string, error) {
	var keys []string
	opts := minio.ListObjectsOptions{
		Prefix:    prefix,
		Recursive: true,
	}
	for obj := range p.client.ListObjects(ctx, p.bucket, opts) {
		if obj.Err != nil {
			return nil, obj.Err
		}
		keys = append(keys, obj.Key)
	}
	return keys, nil
}

// Delete removes an object from the S3 bucket.
func (p *S3Provider) Delete(ctx context.Context, key string) error {
	return p.client.RemoveObject(ctx, p.bucket, key, minio.RemoveObjectOptions{})
}

// Stat returns size and normalized ETag metadata for an object stored in S3.
func (p *S3Provider) Stat(ctx context.Context, key string) (providers.ObjectInfo, error) {
	info, err := p.client.StatObject(ctx, p.bucket, key, minio.StatObjectOptions{})
	if err != nil {
		return providers.ObjectInfo{}, wrapS3NotFound(err)
	}
	return providers.ObjectInfo{
		Key:  info.Key,
		Size: info.Size,
		ETag: strings.Trim(info.ETag, `"`),
	}, nil
}

// wrapS3NotFound normalizes S3 404/NoSuchKey responses to os.ErrNotExist for O(1) existence checks.
func wrapS3NotFound(err error) error {
	if err == nil {
		return nil
	}
	errResp := minio.ToErrorResponse(err)
	if errResp.StatusCode == http.StatusNotFound ||
		errResp.Code == "NoSuchKey" ||
		errResp.Code == "NoSuchObject" ||
		errResp.Code == "NotFound" {
		return fmt.Errorf("%w: %v", os.ErrNotExist, err)
	}
	return err
}
