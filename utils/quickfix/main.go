package main

import (
	"context"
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

	<-ctx.Done()
}
