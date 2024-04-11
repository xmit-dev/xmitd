package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"github.com/xmit-co/xmit.co/model"
	"github.com/xmit-co/xmit.co/shared"
	"github.com/xmit-co/xmit/protocol"
	"github.com/zeebo/blake3"
	etcdc "go.etcd.io/etcd/client/v3"
	"log"
)

func main() {
	ctx := context.Background()

	var b [16]byte
	_, err := rand.Read(b[:])
	if err != nil {
		log.Fatalf("Failed to generate API key (%s)", err)
	}
	key := base64.RawURLEncoding.EncodeToString(b[:])
	keyHash := protocol.Hash(blake3.Sum256([]byte(key)))

	etcd, err := etcdc.New(shared.EtcdConfig)
	if err != nil {
		log.Fatalf("Failed to dial etcd (%s)", err)
	}
	defer func() {
		_ = etcd.Close()
	}()

	if err = model.CreateAPIKeyLookup(ctx, etcd, keyHash, &(model.APIKeyLookup{})); err != nil {
		log.Fatalf("Failed to create API key lookup (%s)", err)
	}

	if err = model.CreateUser(ctx, etcd, &(model.User{
		Name: "root",
		Teams: map[uint64]struct{}{
			0: {},
		},
		APIKeys: map[protocol.Hash]model.CredInfo{
			keyHash: {},
		},
	})); err != nil {
		log.Fatalf("Failed to create user (%s)", err)
	}

	if err = model.CreateTeam(ctx, etcd, &(model.Team{
		Name: "root",
		Users: map[uint64]struct{}{
			0: {},
		},
		Sites: map[uint64]struct{}{
			0: {},
		},
		DefaultSettings: model.SiteSettings{
			PublishInstantly: true,
		},
	})); err != nil {
		log.Fatalf("Failed to create team (%s)", err)
	}

	if err = model.CreateSite(ctx, etcd, &(model.Site{
		Name:   shared.OurDomain,
		TeamID: 0,
		Settings: model.SiteSettings{
			PublishInstantly: true,
		},
	})); err != nil {
		log.Fatalf("Failed to create site (%s)", err)
	}

	if err := model.CreateDomain(ctx, etcd, &(model.Domain{
		Name:   shared.OurDomain,
		TeamID: 0,
		SiteID: 0,
	})); err != nil {
		log.Fatalf("Failed to create domain (%s)", err)
	}

	log.Printf("root API key %v", key)
}
