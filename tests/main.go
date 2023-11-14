package main

import (
	"github.com/fxamacker/cbor/v2"
	"os"
)

type Hash [32]byte

type Node struct {
	Children map[string]*Node `cbor:"1,keyasint,omitempty"`
	Hash     *Hash            `cbor:"2,keyasint,omitempty"`
}

func main() {
	bytes, err := cbor.Marshal(Node{})
	if err != nil {
		panic(err)
	}
	os.WriteFile("test.cbor", bytes, 0644)
}
