package main

import (
	"context"
	"fmt"
	"github.com/xmit-co/xmit.co/encoding"
	"github.com/xmit-co/xmit.co/model"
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

	res, err := etcd.Get(ctx, "/d/", etcdc.WithPrefix())
	if err != nil {
		log.Fatalf("Failed to get (%s)", err)
	}
	for _, kv := range res.Kvs {
		domain, err := model.GetDomain(ctx, etcd, string(kv.Key[3:]))
		if err != nil {
			log.Fatalf("Failed to get domain (%s)", err)
		}
		if domain.Bundle != nil {
			continue
		}
		for {
			site, sm, err := model.GetSite(ctx, etcd, domain.SiteID)
			if err != nil {
				log.Fatalf("Failed to get site (%s)", err)
			}
			if _, ok := site.Domains[domain.Name]; ok {
				break
			}
			if site.Domains == nil {
				site.Domains = make(map[string]struct{})
			}
			site.Domains[domain.Name] = struct{}{}
			sb, err := encoding.Mode.Marshal(site)
			if err != nil {
				log.Fatalf("Failed to marshal site (%s)", err)
			}
			siteKey := fmt.Sprintf("/s/%d", site.ID)
			txnr, err := etcd.Txn(ctx).
				If(etcdc.Compare(etcdc.ModRevision(siteKey), "=", sm)).
				Then(etcdc.OpPut(siteKey, string(sb))).
				Commit()
			if err != nil {
				log.Fatalf("Failed to commit (%s)", err)
			}
			if txnr.Succeeded {
				log.Printf("Added domain %s to site %d", domain.Name, site.ID)
				break
			}
		}
	}
}
