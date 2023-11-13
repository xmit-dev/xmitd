package main

import (
	"context"
	"github.com/fxamacker/cbor/v2"
	"github.com/xmit-co/xmit.co/shared"
	clientv3 "go.etcd.io/etcd/client/v3"
	"log"
	"os"
	"time"
)

func main() {
	ctx := context.Background()

	cert, err := os.ReadFile(os.Args[2])
	if err != nil {
		log.Fatalf("Failed to read cert (%s)", err)
	}
	key, err := os.ReadFile(os.Args[3])
	if err != nil {
		log.Fatalf("Failed to read key (%s)", err)
	}

	pair := shared.CertPair{
		Cert: cert,
		Key:  key,
	}
	bytes, err := cbor.Marshal(pair, cbor.EncOptions{})

	etcd, err := clientv3.New(clientv3.Config{
		Endpoints:   shared.ETCD_ENDPOINTS,
		DialTimeout: 5 * time.Second,
	})
	if err != nil {
		log.Fatalf("Failed to dial etcd (%s)", err)
	}

	_, err = etcd.Put(ctx, "/certs/"+os.Args[1], string(bytes))
	if err != nil {
		log.Fatalf("Failed to put cert (%s)", err)
	}
}
