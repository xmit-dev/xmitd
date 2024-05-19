package storage

import (
	"bytes"
	"context"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/bradfitz/gomemcache/memcache"
	"github.com/xmit-co/xmit.co/shared"
	"go.opentelemetry.io/otel"
	"io"
	"os"
)

var (
	memcacheTracer = otel.Tracer("memcache")
	s3Tracer       = otel.Tracer("s3")
)

type Storage interface {
	Has(ctx context.Context, key string) bool
	Get(ctx context.Context, key string, cacheable bool) ([]byte, error)
	Put(ctx context.Context, key string, value []byte) error
	Delete(ctx context.Context, key string) error
	KeysOfPrefix(ctx context.Context, prefix string) ([]string, error)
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
	c, span := memcacheTracer.Start(ctx, "has")
	defer span.End()
	if _, err := r.cache.Get("@" + key); err == nil {
		return true
	}
	has := r.underlying.Has(c, key)
	if has {
		_ = r.cache.Set(&memcache.Item{
			Key:   "@" + key,
			Value: []byte{},
		})
	}
	return has
}

func (r Memcache) Get(ctx context.Context, key string, cacheable bool) ([]byte, error) {
	c, span := memcacheTracer.Start(ctx, "get")
	defer span.End()
	if !cacheable {
		return r.underlying.Get(c, key, false)
	}
	if cached, err := r.cache.Get("r" + key); err == nil {
		return cached.Value, nil
	}
	value, err := r.underlying.Get(c, key, cacheable)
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
	c, span := memcacheTracer.Start(ctx, "put")
	defer span.End()
	err := r.underlying.Put(c, key, value)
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
	c, span := memcacheTracer.Start(ctx, "delete")
	defer span.End()
	return r.underlying.Delete(c, key)
}

func (r Memcache) KeysOfPrefix(ctx context.Context, prefix string) ([]string, error) {
	return r.underlying.KeysOfPrefix(ctx, prefix)
}

func (w *S3) Has(ctx context.Context, key string) bool {
	c, span := s3Tracer.Start(ctx, "has")
	defer span.End()
	_, err := w.client.HeadObject(c, &s3.HeadObjectInput{
		Bucket: &w.bucket,
		Key:    &key,
	})
	return err == nil
}

func (w *S3) Get(ctx context.Context, key string, cacheable bool) ([]byte, error) {
	c, span := s3Tracer.Start(ctx, "get")
	defer span.End()
	res, err := w.client.GetObject(c, &s3.GetObjectInput{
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

func (w *S3) Put(ctx context.Context, key string, value []byte) error {
	c, span := s3Tracer.Start(ctx, "put")
	defer span.End()
	_, err := w.client.PutObject(c, &s3.PutObjectInput{
		Bucket: &w.bucket,
		Key:    &key,
		Body:   bytes.NewReader(value),
	})
	return err
}

func (w *S3) Delete(ctx context.Context, key string) error {
	c, span := s3Tracer.Start(ctx, "delete")
	defer span.End()
	_, err := w.client.DeleteObject(c, &s3.DeleteObjectInput{
		Bucket: &w.bucket,
		Key:    &key,
	})
	return err
}

func (w *S3) KeysOfPrefix(ctx context.Context, prefix string) ([]string, error) {
	c, span := s3Tracer.Start(ctx, "keys_of_prefix")
	defer span.End()
	res := []string{}
	var tok *string
	for {
		out, err := w.client.ListObjectsV2(c, &s3.ListObjectsV2Input{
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
	endpoint := "http://127.0.0.1:9000"
	creds := credentials.NewStaticCredentialsProvider(os.Getenv("STORAGE_ACCESS_KEY"), os.Getenv("STORAGE_SECRET_KEY"), "")
	client := s3.New(s3.Options{
		BaseEndpoint: &endpoint,
		UsePathStyle: true,
		Credentials:  creds,
		Region:       "us-east-1",
	}, func(o *s3.Options) {})
	return &Memcache{
		cache: cache,
		underlying: &S3{
			client: client,
			bucket: shared.OurDomain,
		},
	}, nil
}
