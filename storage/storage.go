package storage

import (
	"bytes"
	"context"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/bradfitz/gomemcache/memcache"
	"github.com/xmit-co/xmit.co/shared"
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

func (r Memcache) Get(ctx context.Context, key string) ([]byte, error) {
	if cached, err := r.cache.Get("r" + key); err == nil {
		return cached.Value, nil
	}
	value, err := r.underlying.Get(ctx, key)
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

func New(cache *memcache.Client) (Storage, error) {
	endpoint := "https://" + os.Getenv("STORAGE_HOST")
	creds := credentials.NewStaticCredentialsProvider(os.Getenv("STORAGE_ACCESS_KEY"), os.Getenv("STORAGE_SECRET_KEY"), "")
	client := s3.New(s3.Options{
		BaseEndpoint: &endpoint,
		Credentials:  creds,
		Region:       os.Getenv("STORAGE_REGION"),
		UsePathStyle: true,
	}, func(o *s3.Options) {})
	return &Memcache{
		cache: cache,
		underlying: &Wasabi{
			client: client,
			bucket: shared.OurDomain,
		},
	}, nil
}
