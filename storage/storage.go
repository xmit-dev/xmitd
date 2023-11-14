package storage

import (
	"bytes"
	"context"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/dgraph-io/ristretto"
	"io"
	"os"
)

type Storage interface {
	Has(ctx context.Context, key string) bool
	Get(ctx context.Context, key string) ([]byte, error)
	Put(ctx context.Context, key string, value []byte) error
	Delete(ctx context.Context, key string) error
}

type Wasabi struct {
	client *s3.Client
	bucket string
}

type Ristretto struct {
	hasCache   *ristretto.Cache
	cache      *ristretto.Cache
	underlying Storage
}

func (r Ristretto) Has(ctx context.Context, key string) bool {
	if _, found := r.hasCache.Get(key); found {
		return true
	}
	has := r.underlying.Has(ctx, key)
	if has {
		r.hasCache.Set(key, struct{}{}, 1)
	}
	return has
}

func (r Ristretto) Get(ctx context.Context, key string) ([]byte, error) {
	if cached, found := r.cache.Get(key); found {
		return cached.([]byte), nil
	}
	value, err := r.underlying.Get(ctx, key)
	if err != nil {
		return nil, err
	}
	r.hasCache.Set(key, struct{}{}, 1)
	r.cache.Set(key, value, int64(len(value)))
	return value, nil
}

func (r Ristretto) Put(ctx context.Context, key string, value []byte) error {
	err := r.underlying.Put(ctx, key, value)
	if err == nil {
		r.hasCache.Set(key, struct{}{}, 1)
		r.cache.Set(key, value, int64(len(value)))
	}
	return err
}

func (r Ristretto) Delete(ctx context.Context, key string) error {
	return r.underlying.Delete(ctx, key)
}

func (w *Wasabi) Has(ctx context.Context, key string) bool {
	_, err := w.client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: &w.bucket,
		Key:    &key,
	})
	return err == nil
}

func (w *Wasabi) Get(ctx context.Context, key string) ([]byte, error) {
	res, err := w.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: &w.bucket,
		Key:    &key,
	})
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = res.Body.Close()
	}()
	return io.ReadAll(res.Body)
}

func (w *Wasabi) Put(ctx context.Context, key string, value []byte) error {
	_, err := w.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: &w.bucket,
		Key:    &key,
		Body:   bytes.NewReader(value),
	})
	return err
}

func (w *Wasabi) Delete(ctx context.Context, key string) error {
	_, err := w.client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: &w.bucket,
		Key:    &key,
	})
	return err
}

func New() (Storage, error) {
	endpoint := "https://" + os.Getenv("STORAGE_HOST")
	creds := credentials.NewStaticCredentialsProvider(os.Getenv("STORAGE_ACCESS_KEY"), os.Getenv("STORAGE_SECRET_KEY"), "")
	client := s3.New(s3.Options{
		BaseEndpoint: &endpoint,
		Credentials:  creds,
		Region:       os.Getenv("STORAGE_REGION"),
		UsePathStyle: true,
	}, func(o *s3.Options) {})
	cache, err := ristretto.NewCache(&ristretto.Config{
		NumCounters: 1e7,
		MaxCost:     1 << 30,
		BufferItems: 64,
	})
	if err != nil {
		return nil, err
	}
	hasCache, err := ristretto.NewCache(&ristretto.Config{
		NumCounters: 1e7,
		MaxCost:     1 << 28,
		BufferItems: 64,
	})
	if err != nil {
		return nil, err
	}
	return &Ristretto{
		cache:    cache,
		hasCache: hasCache,
		underlying: &Wasabi{
			client: client,
			bucket: "xmit",
		},
	}, nil
}
