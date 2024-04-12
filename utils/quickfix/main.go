package main

import (
	"context"
	"fmt"
	"github.com/xmit-co/xmit.co/encoding"
	"github.com/xmit-co/xmit.co/model"
	"github.com/xmit-co/xmit.co/shared"
	etcdc "go.etcd.io/etcd/client/v3"
	"log"
	"strconv"
	"strings"
)

type Rec struct {
	launches []uint64
	uploads  []uint64
}

func main() {
	ctx := context.Background()

	etcd, err := etcdc.New(shared.EtcdConfig)
	if err != nil {
		log.Fatalf("Failed to dial etcd (%s)", err)
	}
	defer func() {
		_ = etcd.Close()
	}()

	res, err := etcd.Get(ctx, "/s/", etcdc.WithPrefix(), etcdc.WithLimit(0))
	if err != nil {
		log.Fatalf("Failed to get (%s)", err)
	}

	siteToRec := make(map[uint64]Rec)

	for _, kv := range res.Kvs {
		b := string(kv.Key)
		p := strings.Split(b, "/")
		if len(p) != 5 {
			log.Printf("Skipping %s", b)
			continue
		}
		siteId, err := strconv.ParseUint(p[2], 10, 64)
		if err != nil {
			log.Fatalf("Failed to parse siteId (%s)", err)
		}
		rec, ok := siteToRec[siteId]
		if !ok {
			rec = Rec{}
		}
		id, err := strconv.ParseUint(p[4], 10, 64)
		if err != nil {
			log.Fatalf("Failed to parse id (%s)", err)
		}
		if p[3] == "l" {
			rec.launches = append(rec.launches, id)
		} else {
			rec.uploads = append(rec.uploads, id)
		}
		siteToRec[siteId] = rec
	}

	for siteId, rec := range siteToRec {
		for {
			site, sm, err := model.GetSite(ctx, etcd, siteId)
			if err != nil {
				log.Fatalf("Failed to get site (%s)", err)
			}
			if site == nil {
				log.Fatalf("Site not found")
			}
			site.Launches = make(map[uint64]struct{})
			site.Uploads = make(map[uint64]struct{})
			for _, id := range rec.launches {
				site.Launches[id] = struct{}{}
			}
			for _, id := range rec.uploads {
				site.Uploads[id] = struct{}{}
			}
			sb, err := encoding.Mode.Marshal(site)
			if err != nil {
				log.Fatalf("Failed to marshal site (%s)", err)
			}
			txnr, err := etcd.Txn(ctx).
				If(etcdc.Compare(etcdc.ModRevision(fmt.Sprintf("/s/%d", siteId)), "=", sm)).
				Then(etcdc.OpPut(fmt.Sprintf("/s/%d", siteId), string(sb))).
				Commit()
			if err != nil {
				log.Fatalf("Failed to commit (%s)", err)
			}
			if txnr.Succeeded {
				log.Printf("Updated site %d", site.ID)
				break
			}
		}
	}
}
