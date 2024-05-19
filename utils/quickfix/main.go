package main

import (
	"context"
	"fmt"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/xmit-co/xmit.co/encoding"
	"github.com/xmit-co/xmit.co/shared"
	"io"
	"log"
	"os"
	"strconv"
	"strings"
)

func extract(key string) (siteID uint64, hash string, match bool) {
	parts := strings.Split(key, "/")
	if len(parts) != 3 {
		return
	}
	if parts[1] != "p" {
		return
	}
	var err error
	if siteID, err = strconv.ParseUint(parts[0], 10, 64); err != nil {
		return
	}
	hash = parts[2]
	match = true
	return
}

func main() {
	ctx := context.Background()
	endpoint := "http://127.0.0.1:9000"
	creds := credentials.NewStaticCredentialsProvider(os.Getenv("STORAGE_ACCESS_KEY"), os.Getenv("STORAGE_SECRET_KEY"), "")
	client := s3.New(s3.Options{
		BaseEndpoint: &endpoint,
		UsePathStyle: true,
		Credentials:  creds,
		Region:       "us-east-1",
	}, func(o *s3.Options) {})

	var marker *string

	for {
		objects, err := client.ListObjects(ctx, &s3.ListObjectsInput{
			Bucket: &shared.OurDomain,
			Marker: marker,
		})

		if err != nil {
			panic(err)
		}

		for _, obj := range objects.Contents {
			siteID, hash, match := extract(*obj.Key)
			if match {
				if err := process(ctx, client, siteID, hash); err != nil {
					panic(err)
				}
			}
		}

		if objects.IsTruncated == nil || !*objects.IsTruncated {
			break
		}
		marker = objects.NextMarker
	}
}

func process(ctx context.Context, client *s3.Client, siteID uint64, hash string) error {
	rawKey := fmt.Sprintf("%d/p/%s", siteID, hash)
	brotliKey := fmt.Sprintf("%d/B/%s", siteID, hash)
	_, err := client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: &shared.OurDomain,
		Key:    &brotliKey,
	})
	hasBrotli := err == nil
	gzipKey := fmt.Sprintf("%d/z/%s", siteID, hash)
	_, err = client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: &shared.OurDomain,
		Key:    &gzipKey,
	})
	hasGzip := err == nil
	var b []byte
	if !hasBrotli || !hasGzip {
		res, err := client.GetObject(ctx, &s3.GetObjectInput{
			Bucket: &shared.OurDomain,
			Key:    &rawKey,
		})
		if err != nil {
			return err
		}
		if b, err = io.ReadAll(res.Body); err != nil {
			return err
		}
	}
	if !hasBrotli {
		log.Printf("No brotli for %d/%s", siteID, hash)
		brotlis := shared.Brotli(b)
		brotlib, err := encoding.Mode.Marshal(brotlis)
		if err != nil {
			return err
		}
		if _, err = client.PutObject(ctx, &s3.PutObjectInput{
			Bucket: &shared.OurDomain,
			Key:    &brotliKey,
			Body:   strings.NewReader(string(brotlib)),
		}); err != nil {
			return err
		}

	}
	if !hasGzip {
		log.Printf("No gzip for %d/%s", siteID, hash)
		gzips := shared.Gzip(b)
		gzipb, err := encoding.Mode.Marshal(gzips)
		if err != nil {
			return err
		}
		if _, err = client.PutObject(ctx, &s3.PutObjectInput{
			Bucket: &shared.OurDomain,
			Key:    &gzipKey,
			Body:   strings.NewReader(string(gzipb)),
		}); err != nil {
			return err
		}

	}
	return nil
}
