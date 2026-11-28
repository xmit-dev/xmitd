package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/bradfitz/gomemcache/memcache"
	"github.com/xmit-co/xmitd/shared"
	"github.com/xmit-co/xmitd/storage"
	etcdc "go.etcd.io/etcd/client/v3"
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: xstore has|get|put|delete|gc [arguments]")
	}

	ctx := context.Background()
	if os.Args[1] == "gc" {
		ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := runGC(ctx, os.Args[2:]); err != nil && !errors.Is(err, flag.ErrHelp) {
			log.Fatal(err)
		}
		return
	}

	cache := memcache.New("127.0.0.1:11211")
	store, err := storage.New(cache)
	if err != nil {
		log.Fatal(err)
	}

	switch os.Args[1] {
	case "has":
		if len(os.Args) < 3 {
			log.Fatal("Missing key")
		}
		fmt.Println(store.Has(ctx, os.Args[2]))
	case "get":
		if len(os.Args) < 3 {
			log.Fatal("Missing key")
		}
		b, err := store.Get(ctx, os.Args[2], false)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Print(string(b))
	case "put":
		if len(os.Args) < 4 {
			log.Fatal("Missing key or file")
		}
		content, err := os.ReadFile(os.Args[3])
		if err != nil {
			log.Fatal(err)
		}
		if scope, _, _, managed := objectScope(os.Args[2]); managed {
			e, err := etcdc.New(shared.EtcdConfig)
			if err != nil {
				log.Fatal(err)
			}
			defer e.Close()
			ctx, err = storage.ProtectUpload(ctx, e, scope)
			if err != nil {
				log.Fatal(err)
			}
		}
		if err := store.Put(ctx, os.Args[2], content); err != nil {
			log.Fatal(err)
		}
	case "delete":
		if len(os.Args) < 3 {
			log.Fatal("Missing key")
		}
		if err := store.Delete(ctx, os.Args[2]); err != nil {
			log.Fatal(err)
		}
	}
}
