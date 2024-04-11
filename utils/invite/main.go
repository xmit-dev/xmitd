package main

import (
	"context"
	"github.com/xmit-co/xmit.co/model"
	"github.com/xmit-co/xmit.co/shared"
	etcdc "go.etcd.io/etcd/client/v3"
	"log"
	"os"
	"strconv"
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

	tid := uint64(0)
	uid := uint64(0)
	if len(os.Args) > 1 {
		tid, err = strconv.ParseUint(os.Args[1], 10, 64)
		if err != nil {
			log.Fatalf("Failed to parse team ID (%s)", err)
		}
	}

	if len(os.Args) > 2 {
		uid, err = strconv.ParseUint(os.Args[2], 10, 64)
		if err != nil {
			log.Fatalf("Failed to parse user ID (%s)", err)
		}
	}

	if code, err := model.InsertTeamInvite(ctx, etcd, uid, tid); err != nil {
		log.Fatalf("Failed to insert team invite (%s)", err)
	} else {
		log.Printf("invite code %v", code)
	}
}
