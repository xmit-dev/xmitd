package main

import (
	"context"
	"github.com/xmit-co/xmit.co/encoding"
	"github.com/xmit-co/xmit.co/shared"
	etcdc "go.etcd.io/etcd/client/v3"
	"log"
	"os"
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
	bytes, err := encoding.Mode.Marshal(pair)
	if err != nil {
		log.Fatalf("Failed to marshal cert (%s)", err)
	}

	etcd, err := etcdc.New(shared.EtcdConfig)
	if err != nil {
		log.Fatalf("Failed to dial etcd (%s)", err)
	}

	_, err = etcd.Put(ctx, "/c/"+os.Args[1], string(bytes))
	if err != nil {
		log.Fatalf("Failed to put cert (%s)", err)
	}
}
