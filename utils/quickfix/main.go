package main

import (
	"context"
	"encoding/base64"
	"log"

	"github.com/fxamacker/cbor/v2"
	"github.com/xmit-co/xmit/protocol"
	"github.com/xmit-co/xmitd/model"
	"github.com/xmit-co/xmitd/shared"
	etcdc "go.etcd.io/etcd/client/v3"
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

	res, _ := etcd.Get(ctx, "/a/", etcdc.WithPrefix())
	for _, kv := range res.Kvs {
		key, err := base64.RawURLEncoding.DecodeString(string(kv.Key[3:]))
		if err != nil {
			log.Fatalf("Failed to decode key: %v", err)
		}
		var a model.APIKeyLookup
		if err := cbor.Unmarshal(kv.Value, &a); err != nil {
			log.Fatalf("Failed to unmarshal: %v", err)
		}
		switch a.Type {
		case model.OwnedByUser:
			log.Printf("Looking up %s in user %d", kv.Key, a.Owner)
			user, _, err := model.GetUser(ctx, etcd, a.Owner)
			if err != nil {
				log.Printf("Failed to get user %d for key %s: %v", a.Owner, kv.Key, err)
				continue
			}
			if user == nil || user.APIKeys == nil {
				log.Printf("User %d has no API keys, weird leftover %s", a.Owner, kv.Key)
				continue
			}
			if _, ok := user.APIKeys[protocol.Hash(key)]; ok {
				log.Printf("Correctly found %s in user %d", kv.Key, a.Owner)
				continue
			}
		case model.OwnedByTeam:
			log.Printf("Looking up %s in team %d", kv.Key, a.Owner)
			team, _, err := model.GetTeam(ctx, etcd, a.Owner)
			if err != nil {
				log.Printf("Failed to get team %d for key %s: %v", a.Owner, kv.Key, err)
				continue
			}
			if team == nil || team.APIKeys == nil {
				log.Printf("Team %d has no API keys, weird leftover %s", a.Owner, kv.Key)
				continue
			}
			if _, ok := team.APIKeys[protocol.Hash(key)]; ok {
				log.Printf("Correctly found %s in team %d", kv.Key, a.Owner)
				continue
			}
		}

		log.Printf("Key %s not found in user/team %d", kv.Key, a.Owner)
	}
}
