package main

import (
	"context"
	"github.com/fxamacker/cbor/v2"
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

	res, err := etcd.Get(ctx, "/t/", etcdc.WithPrefix())
	if err != nil {
		log.Fatalf("Failed to get (%s)", err)
	}

	for _, kv := range res.Kvs {
		var team model.Team
		if err := cbor.Unmarshal(kv.Value, &team); err != nil {
			log.Fatalf("Failed to unmarshal team (%s)", err)
		}
		if team.Sites == nil {
			continue
		}
		for s := range team.Sites {
			site, _, err := model.GetSite(ctx, etcd, s)
			if err != nil {
				log.Fatalf("Failed to get site (%s)", err)
			}
			if site == nil {
				delete(team.Sites, s)
			}
		}
		tb, err := encoding.Mode.Marshal(team)
		if err != nil {
			log.Fatalf("Failed to marshal team (%s)", err)
		}
		_, err = etcd.Put(ctx, string(kv.Key), string(tb))
		if err != nil {
			log.Fatalf("Failed to put team (%s)", err)
		}
	}
}
