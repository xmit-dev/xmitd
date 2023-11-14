package main

import (
	"context"
	"github.com/redis/go-redis/v9"
	"github.com/xmit-co/xmit.co/shared"
	clientv3 "go.etcd.io/etcd/client/v3"
	"log"
	"time"
)

func main() {
	ctx := context.Background()

	etcd, err := clientv3.New(clientv3.Config{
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
			clientv3.WithPrefix(),
			clientv3.WithKeysOnly(),
			clientv3.WithRev(rev))
		for ev := range ch {
			if ev.Canceled {
				log.Printf("Watch canceled (%v)", ev.Err())
			}
			rev = ev.Header.Revision
			for _, event := range ev.Events {
				key := string(event.Kv.Key)
				if res := client.Publish(ctx, key, event.Type.String()); res.Err() != nil {
					log.Fatalf("Failed to publish (%s)", res.Err())
				}
			}
		}
	}
}
