package main

import (
	"context"
	"encoding/hex"
	"github.com/fxamacker/cbor/v2"
	"github.com/redis/go-redis/v9"
	"github.com/xmit-co/xmit.co/model"
	"log"
)

type Hash [32]byte

type Node struct {
	Children map[string]*Node `cbor:"1,keyasint,omitempty"`
	Hash     *Hash            `cbor:"2,keyasint,omitempty"`
}

func main() {
	ctx := context.Background()

	client := redis.NewClient(&redis.Options{})
	defer func() {
		_ = client.Close()
	}()

	subscriber := client.PSubscribe(ctx, "*")
	defer func() {
		_ = subscriber.Close()
	}()

	for msg := range subscriber.Channel() {
		payload := []byte(msg.Payload)
		var v model.RedisValue
		if err := cbor.Unmarshal(payload, &v); err != nil {
			log.Fatalf("Could not unmarshal: %v", err)
		}
		if v == nil {
			log.Println(msg.Channel, "DELETE")
		} else {
			log.Println(msg.Channel, hex.EncodeToString(*v))
		}
	}
}
