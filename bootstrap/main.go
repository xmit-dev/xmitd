package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"github.com/xmit-co/xmit.co/model"
	"github.com/xmit-co/xmit.co/shared"
	etcdc "go.etcd.io/etcd/client/v3"
	"log"
	"time"
)

func main() {
	ctx := context.Background()

	var b [16]byte
	_, err := rand.Read(b[:])
	if err != nil {
		log.Fatalf("Failed to generate API key (%s)", err)
	}
	key := base64.RawURLEncoding.EncodeToString(b[:])

	etcd, err := etcdc.New(etcdc.Config{
		Endpoints:   shared.EtcdEndpoints,
		DialTimeout: 5 * time.Second,
	})
	if err != nil {
		log.Fatalf("Failed to dial etcd (%s)", err)
	}
	defer func() {
		_ = etcd.Close()
	}()

	if err = model.CreateAPIKeyLookup(ctx, etcd, key, &(model.APIKeyLookup{})); err != nil {
		log.Fatalf("Failed to create API key lookup (%s)", err)
	}

	if err = model.CreateUser(ctx, etcd, &(model.User{
		Name: "root",
		Teams: map[uint64]struct{}{
			0: {},
		},
		APIKeys: map[string]model.CredInfo{
			key: {},
		},
	})); err != nil {
		log.Fatalf("Failed to create user (%s)", err)
	}

	if err = model.CreateTeam(ctx, etcd, &(model.Team{
		Name: "root",
		Users: map[uint64]struct{}{
			0: {},
		},
		DefaultSettings: model.SiteSettings{
			PublishInstantly: true,
		},
	})); err != nil {
		log.Fatalf("Failed to create team (%s)", err)
	}

	if err = model.CreateSite(ctx, etcd, &(model.Site{
		Name:   "xmit.co",
		TeamID: 0,
		Settings: model.SiteSettings{
			PublishInstantly: true,
		},
	})); err != nil {
		log.Fatalf("Failed to create site (%s)", err)
	}

	if err := model.CreateDomain(ctx, etcd, &(model.Domain{
		Name:   "xmit.co",
		TeamID: 0,
		SiteID: 0,
	})); err != nil {
		log.Fatalf("Failed to create domain (%s)", err)
	}

	log.Printf("root API key %v", key)
}
