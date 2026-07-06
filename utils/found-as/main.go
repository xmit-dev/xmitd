package main

import (
	"context"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"github.com/xmit-co/xmitd/shared"
	"github.com/xmit-co/xmitd/storage"
)

func main() {
	ctx := context.Background()

	store, err := storage.New(nil)
	if err != nil {
		log.Fatalf("Failed to create storage: %v", err)
	}

	infos, err := store.KeyInfosOfPrefix(ctx, "F/")
	if err != nil {
		log.Fatalf("Failed to list pages: %v", err)
	}

	var pages []storage.KeyInfo
	for _, info := range infos {
		escaped, ok := strings.CutSuffix(strings.TrimPrefix(info.Key, "F/"), "/pub")
		if !ok || strings.Contains(escaped, "/") {
			continue
		}
		pages = append(pages, storage.KeyInfo{Key: escaped, ModTime: info.ModTime})
	}

	sort.Slice(pages, func(i, j int) bool {
		return pages[i].ModTime.Before(pages[j].ModTime)
	})

	for _, p := range pages {
		fmt.Printf("%s https://%s/%s\n", p.ModTime.Format(time.RFC3339), shared.FoundDomain, p.Key)
	}
}
