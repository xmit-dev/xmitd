package main

import (
	"context"
	"github.com/fxamacker/cbor/v2"
	"github.com/redis/go-redis/v9"
	"github.com/xmit-co/xmit.co/model"
	"github.com/xmit-co/xmit.co/shared"
	etcdc "go.etcd.io/etcd/client/v3"
	"log"
	"time"
)

func main() {
	ctx := context.Background()

	etcd, err := etcdc.New(etcdc.Config{
		Endpoints:   shared.EtcdEndpoints,
		DialTimeout: 5 * time.Second,
	})
	if err != nil {
		log.Fatalf("Failed to dial etcd (%s)", err)
	}
	defer func() {
		_ = etcd.Close()
	}()

	client := redis.NewClient(&redis.Options{})
	defer func() {
		_ = client.Close()
	}()

	var rev int64

	for {
		ch := etcd.Watch(ctx, "",
			etcdc.WithPrefix(),
			etcdc.WithRev(rev))
		for ev := range ch {
			if ev.Canceled {
				log.Printf("Watch canceled: %v", ev.Err())
			}
			rev = ev.Header.Revision
			for _, event := range ev.Events {
				key := string(event.Kv.Key)
				var val model.RedisValue
				if event.Type == etcdc.EventTypeDelete {
					val = nil
				} else {
					val = &event.Kv.Value
				}
				payload, err := cbor.Marshal(val)
				if err != nil {
					log.Fatalf("Failed to marshal: %v", err)
				}
				if res := client.Publish(ctx, key, string(payload)); res.Err() != nil {
					log.Fatalf("Failed to publish: %s", res.Err())
				}
			}
		}
	}
}
