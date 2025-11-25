package storage

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"

	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
	"github.com/bradfitz/gomemcache/memcache"
	"github.com/xmit-co/xmitd/shared"
)

type Storage interface {
	Has(ctx context.Context, key string) bool
	Get(ctx context.Context, key string, cacheable bool) ([]byte, error)
	Put(ctx context.Context, key string, value []byte) error
	Delete(ctx context.Context, key string) error
	KeysOfPrefix(ctx context.Context, prefix string) ([]string, error)
}

var ErrMissing = errors.New("no such key")

type S3 struct {
	client *s3.Client
	bucket string
}

type Memcache struct {
	cache      *memcache.Client
	underlying Storage
}

func (r Memcache) Has(ctx context.Context, key string) bool {
	if _, err := r.cache.Get("@" + key); err == nil {
		return true
	}
	has := r.underlying.Has(ctx, key)
	if has {
		_ = r.cache.Set(&memcache.Item{
			Key:   "@" + key,
			Value: []byte{},
		})
	}
	return has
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
		Key:   "@" + key,
		Value: []byte{},
	})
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
			Key:   "@" + key,
			Value: []byte{},
		})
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

func (w S3) Has(ctx context.Context, key string) bool {
	_, err := w.client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: &w.bucket,
		Key:    &key,
	})
	return err == nil
}

func (w S3) Get(ctx context.Context, key string, cacheable bool) ([]byte, error) {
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
}

func (w S3) Put(ctx context.Context, key string, value []byte) error {
	_, err := w.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: &w.bucket,
		Key:    &key,
		Body:   bytes.NewReader(value),
	})
	return err
}

func (w S3) Delete(ctx context.Context, key string) error {
	_, err := w.client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: &w.bucket,
		Key:    &key,
	})
	return err
}

func (w S3) KeysOfPrefix(ctx context.Context, prefix string) ([]string, error) {
	res := []string{}
	var tok *string
	for {
		out, err := w.client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
			Bucket:            &w.bucket,
			Prefix:            &prefix,
			ContinuationToken: tok,
		})
		if err != nil {
			return nil, err
		}
		for _, obj := range out.Contents {
			res = append(res, *obj.Key)
		}
		tok = out.NextContinuationToken
		if tok == nil {
			break
		}
	}
	return res, nil
}

func New(cache *memcache.Client) (Storage, error) {
	endpoint := "https://fsn1.your-objectstorage.com"
	creds := credentials.NewStaticCredentialsProvider(os.Getenv("STORAGE_ACCESS_KEY"), os.Getenv("STORAGE_SECRET_KEY"), "")
	client := s3.New(s3.Options{
		BaseEndpoint: &endpoint,
		UsePathStyle: true,
		Credentials:  creds,
		Region:       "us-east-1",
	}, func(o *s3.Options) {})
	raw := S3{
		client: client,
		bucket: "xmit",
	}
	if cache == nil {
		return raw, nil
	}
	return &Memcache{
		cache:      cache,
		underlying: &raw,
	}, nil
}
