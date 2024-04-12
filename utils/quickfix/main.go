package main

import (
	"context"
	"github.com/fxamacker/cbor/v2"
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

	for _, kv := range res.Kvs {
		k := string(kv.Key)
		p := strings.Split(k, "/")
		if len(p) != 5 {
			log.Printf("Skipping %s", k)
			continue
		}
		keySiteID, err := strconv.ParseUint(p[2], 10, 64)
		if err != nil {
			log.Fatalf("Failed to parse site ID from key (%s)", err)
		}
		if p[3] == "l" {
			var launch model.Launch
			err = cbor.Unmarshal(kv.Value, &launch)
			if err != nil {
				log.Fatalf("Failed to unmarshal launch (%s)", err)
			}
			if launch.SiteID != keySiteID {
				launch.SiteID = keySiteID
				vb, err := cbor.Marshal(launch)
				if err != nil {
					log.Fatalf("Failed to marshal launch (%s)", err)
				}
				_, err = etcd.Put(ctx, k, string(vb))
				if err != nil {
					log.Fatalf("Failed to put launch (%s)", err)
				}
			}
		} else {
			var upload model.Upload
			err = cbor.Unmarshal(kv.Value, &upload)
			if err != nil {
				log.Fatalf("Failed to unmarshal upload (%s)", err)
			}
			if upload.SiteID != keySiteID {
				upload.SiteID = keySiteID
				vb, err := cbor.Marshal(upload)
				if err != nil {
					log.Fatalf("Failed to marshal upload (%s)", err)
				}
				_, err = etcd.Put(ctx, k, string(vb))
				if err != nil {
					log.Fatalf("Failed to put upload (%s)", err)
				}
			}
		}
	}
}
