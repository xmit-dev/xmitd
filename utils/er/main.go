package main

import (
	"context"
	"github.com/fxamacker/cbor/v2"
	"github.com/xmit-co/xmit.co/shared"
	etcdc "go.etcd.io/etcd/client/v3"
	"log"
	"os"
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

	for _, v := range os.Args[1:] {
		kvs, err := etcd.Get(ctx, v, etcdc.WithSerializable())
		if err != nil {
			log.Fatalf("Failed to get key %s (%s)", v, err)
		}
		for _, kv := range kvs.Kvs {
			var val interface{}
			if err := cbor.Unmarshal(kv.Value, &val); err != nil {
				log.Fatalf("Failed to unmarshal value (%s)", err)
			} else {
				log.Printf("%s: %v", v, val)
			}
		}
	}
}
