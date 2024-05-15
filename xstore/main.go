package main

import (
	"context"
	"fmt"
	"github.com/bradfitz/gomemcache/memcache"
	"github.com/xmit-co/xmit.co/storage"
	"log"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		os.Exit(1)
	}

	ctx := context.Background()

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
