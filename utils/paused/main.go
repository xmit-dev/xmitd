package main

import (
	"context"
	"log"

	"github.com/fxamacker/cbor/v2"
	"github.com/xmit-co/xmitd/model"
	"github.com/xmit-co/xmitd/shared"
	etcdc "go.etcd.io/etcd/client/v3"
)

func main() {
	ctx := context.Background()

	etcd, err := etcdc.New(shared.EtcdConfig)
	if err != nil {
		log.Fatalf("Failed to dial etcd: %v", err)
	}
	defer func() {
		_ = etcd.Close()
	}()

	kvs, err := etcd.Get(ctx, "/d/", etcdc.WithPrefix(), etcdc.WithSerializable())
	if err != nil {
		log.Fatalf("Failed to get domains: %v", err)
	}

	found := 0
	for _, kv := range kvs.Kvs {
		var d model.Domain
		if err := cbor.Unmarshal(kv.Value, &d); err != nil {
			log.Printf("Failed to unmarshal domain %s: %v", string(kv.Key), err)
			continue
		}

		if d.Cert != nil && d.Cert.Paused {
			found++
			log.Printf("%s: https://%s/api/unpause/%s", d.Name, shared.OurDomain, d.Name)
		}
	}

	if found == 0 {
		log.Printf("No domains with paused cert issuance")
	} else {
		log.Printf("Found %d domain(s) with paused cert issuance", found)
	}
}
