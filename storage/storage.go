package storage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/bradfitz/gomemcache/memcache"
)

type Storage interface {
	Has(ctx context.Context, key string) bool
	Get(ctx context.Context, key string, cacheable bool) ([]byte, error)
	Put(ctx context.Context, key string, value []byte) error
	Delete(ctx context.Context, key string) error
	KeysOfPrefix(ctx context.Context, prefix string) ([]string, error)
	KeyInfosOfPrefix(ctx context.Context, prefix string) ([]KeyInfo, error)
}

type KeyInfo struct {
	Key     string
	ModTime time.Time
}

var ErrMissing = errors.New("no such key")

func is429(err error) bool {
	var re *smithyhttp.ResponseError
	if errors.As(err, &re) {
		return re.HTTPStatusCode() == http.StatusTooManyRequests
	}
	return false
}

func retryWithBackoff[T any](ctx context.Context, fn func() (T, error)) (T, error) {
	const maxRetries = 5
	var zero T
	var lastErr error
	for i := 0; i < maxRetries; i++ {
		result, err := fn()
		if err == nil {
			return result, nil
		}
		if !is429(err) {
			return zero, err
		}
		lastErr = err
		backoff := time.Duration(1<<i)*100*time.Millisecond + time.Duration(rand.Intn(100))*time.Millisecond
		select {
		case <-ctx.Done():
			return zero, ctx.Err()
		case <-time.After(backoff):
		}
	}
	return zero, lastErr
}

type S3 struct {
	client *s3.Client
	bucket string
}

type Memcache struct {
	cache      *memcache.Client
	underlying Storage
}

func (r Memcache) Has(ctx context.Context, key string) bool {
	// A collector on another host can delete an object between requests.
	return r.underlying.Has(ctx, key)
}

func (r Memcache) Get(ctx context.Context, key string, cacheable bool) ([]byte, error) {
	if !cacheable {
		return r.underlying.Get(ctx, key, false)
	}
	if cached, err := r.cache.Get("r" + key); err == nil {
		return cached.Value, nil
	}
	value, err := r.underlying.Get(ctx, key, cacheable)
	if err != nil {
		return nil, err
	}
	_ = r.cache.Set(&memcache.Item{
		Key:   "r" + key,
		Value: value,
	})
	return value, nil
}

func (r Memcache) Put(ctx context.Context, key string, value []byte) error {
	err := r.underlying.Put(ctx, key, value)
	if err == nil {
		_ = r.cache.Set(&memcache.Item{
			Key:   "r" + key,
			Value: value,
		})
	}
	return err
}

func (r Memcache) Delete(ctx context.Context, key string) error {
	return r.underlying.Delete(ctx, key)
}

func (r Memcache) KeysOfPrefix(ctx context.Context, prefix string) ([]string, error) {
	return r.underlying.KeysOfPrefix(ctx, prefix)
}

func (r Memcache) KeyInfosOfPrefix(ctx context.Context, prefix string) ([]KeyInfo, error) {
	return r.underlying.KeyInfosOfPrefix(ctx, prefix)
}

func (w S3) Has(ctx context.Context, key string) bool {
	_, err := retryWithBackoff(ctx, func() (struct{}, error) {
		_, err := w.client.HeadObject(ctx, &s3.HeadObjectInput{
			Bucket: &w.bucket,
			Key:    &key,
		})
		return struct{}{}, err
	})
	return err == nil
}

func (w S3) Get(ctx context.Context, key string, cacheable bool) ([]byte, error) {
	return retryWithBackoff(ctx, func() ([]byte, error) {
		res, err := w.client.GetObject(ctx, &s3.GetObjectInput{
			Bucket: &w.bucket,
			Key:    &key,
		})
		if err != nil {
			var ae smithy.APIError
			if errors.As(err, &ae) && ae.ErrorCode() == "NoSuchKey" {
				return nil, ErrMissing
			}
			return nil, err
		}
		defer func() {
			_ = res.Body.Close()
		}()
		return io.ReadAll(res.Body)
	})
}

func (w S3) Put(ctx context.Context, key string, value []byte) error {
	_, err := retryWithBackoff(ctx, func() (struct{}, error) {
		_, err := w.client.PutObject(ctx, &s3.PutObjectInput{
			Bucket: &w.bucket,
			Key:    &key,
			Body:   bytes.NewReader(value),
		})
		return struct{}{}, err
	})
	return err
}

func (w S3) Delete(ctx context.Context, key string) error {
	_, err := retryWithBackoff(ctx, func() (struct{}, error) {
		_, err := w.client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket: &w.bucket,
			Key:    &key,
		})
		return struct{}{}, err
	})
	return err
}

func (w S3) KeysOfPrefix(ctx context.Context, prefix string) ([]string, error) {
	infos, err := w.KeyInfosOfPrefix(ctx, prefix)
	if err != nil {
		return nil, err
	}
	res := make([]string, 0, len(infos))
	for _, info := range infos {
		res = append(res, info.Key)
	}
	return res, nil
}

func (w S3) KeyInfosOfPrefix(ctx context.Context, prefix string) ([]KeyInfo, error) {
	res := []KeyInfo{}
	var tok *string
	for {
		out, err := retryWithBackoff(ctx, func() (*s3.ListObjectsV2Output, error) {
			return w.client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
				Bucket:            &w.bucket,
				Prefix:            &prefix,
				ContinuationToken: tok,
			})
		})
		if err != nil {
			return nil, err
		}
		for _, obj := range out.Contents {
			if obj.Key == nil {
				return nil, errors.New("S3 listing returned an object without a key")
			}
			info := KeyInfo{Key: *obj.Key}
			if obj.LastModified != nil {
				info.ModTime = *obj.LastModified
			}
			res = append(res, info)
		}
		next := out.NextContinuationToken
		if next == nil {
			if out.IsTruncated != nil && *out.IsTruncated {
				return nil, errors.New("truncated S3 listing without a continuation token")
			}
			break
		}
		if *next == "" || (tok != nil && *next == *tok) {
			return nil, errors.New("S3 listing returned an invalid continuation token")
		}
		tok = next
	}
	return res, nil
}

func New(cache *memcache.Client) (Storage, error) {
	if os.Getenv("XMIT_STORAGE_GARAGE_ONLY") == "1" {
		return garageStorage()
	}

	endpoint := "https://fsn1.your-objectstorage.com"
	if value := os.Getenv("XMIT_STORAGE_ENDPOINT"); value != "" {
		endpoint = value
	}
	bucket := "xmit"
	if value := os.Getenv("XMIT_STORAGE_BUCKET"); value != "" {
		bucket = value
	}
	creds := credentials.NewStaticCredentialsProvider(os.Getenv("STORAGE_ACCESS_KEY"), os.Getenv("STORAGE_SECRET_KEY"), "")
	client := s3.New(s3.Options{
		BaseEndpoint: &endpoint,
		UsePathStyle: true,
		Credentials:  creds,
		Region:       "us-east-1",
	}, func(o *s3.Options) {})
	raw := S3{
		client: client,
		bucket: bucket,
	}
	if cache == nil {
		return raw, nil
	}
	return &Memcache{
		cache:      cache,
		underlying: &raw,
	}, nil
}

func garageStorage() (Storage, error) {
	endpoint := os.Getenv("XMIT_STORAGE_GARAGE_ENDPOINT")
	bucket := os.Getenv("XMIT_STORAGE_GARAGE_BUCKET")
	accessKey := os.Getenv("STORAGE_GARAGE_ACCESS_KEY")
	secretKey := os.Getenv("STORAGE_GARAGE_SECRET_KEY")
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("XMIT_STORAGE_GARAGE_ENDPOINT must be an HTTP or HTTPS endpoint")
	}
	if bucket == "" || accessKey == "" || secretKey == "" {
		return nil, fmt.Errorf("Garage requires a bucket and both credentials")
	}
	client := s3.New(s3.Options{
		BaseEndpoint:               &endpoint,
		UsePathStyle:               true,
		Credentials:                credentials.NewStaticCredentialsProvider(accessKey, secretKey, ""),
		Region:                     "us-east-1",
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
	})
	return S3{client: client, bucket: bucket}, nil
}
