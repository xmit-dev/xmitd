package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"github.com/xmit-co/xmit.co/model"
	"github.com/xmit-co/xmit.co/shared"
	"github.com/zeebo/blake3"
	etcdc "go.etcd.io/etcd/client/v3"
	"io"
	"log"
	"os"
	"strconv"
	"time"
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

	uid := uint64(0)
	if len(os.Args) > 1 {
		uid, err = strconv.ParseUint(os.Args[1], 10, 64)
		if err != nil {
			log.Fatalf("Failed to parse user ID (%s)", err)
		}
	}

	sessionKey := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, sessionKey[:]); err != nil {
		log.Fatalf("Failed to generate session key (%s)", err)
	}

	sessionHash := blake3.Sum256(sessionKey)

	if err := model.UpsertSession(ctx, etcd, sessionHash, &model.Session{
		UserID:    uid,
		CreatedAt: time.Now(),
	}); err != nil {
		log.Fatalf("Failed to upsert session (%s)", err)
	}

	log.Printf("https://%s/recover/%s", shared.OurDomain, base64.RawURLEncoding.EncodeToString(sessionKey))
}
