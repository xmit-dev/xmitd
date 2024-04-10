package main

import (
	"context"
	"github.com/redis/go-redis/v9"
	"github.com/xmit-co/xmit.co/encoding"
	"github.com/xmit-co/xmit.co/model"
	"github.com/xmit-co/xmit.co/shared"
	etcdc "go.etcd.io/etcd/client/v3"
	"log"
)

func main() {
	ctx := context.Background()

	etcd, err := etcdc.New(shared.EtcdConfig)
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
				if event.Type == etcdc.EventTypePut {
					val = &event.Kv.Value
				}
				payload, err := encoding.Mode.Marshal(val)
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
