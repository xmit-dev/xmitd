package main

import (
	"context"
	"github.com/redis/go-redis/v9"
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
		log.Println(msg.Channel, msg.Payload)
	}
}
