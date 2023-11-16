package main

import (
	"encoding/hex"
	"github.com/fxamacker/cbor/v2"
	"log"
)

type WSMessage struct {
	Loaded  bool               `cbor:"1,keyasint,omitempty"` // Connection fully initialized (eg initial state sent). Send it once.
	Updates map[string]*[]byte `cbor:"2,keyasint,omitempty"`
	Errors  []WSError          `cbor:"3,keyasint,omitempty"`
}

type WSError struct {
	Message string `cbor:"1,keyasint"`
}

func main() {
	b, err := hex.DecodeString("a10281a163666f6f4463626172")
	if err != nil {
		panic(err)
	}
	var m WSMessage
	if err := cbor.Unmarshal(b, &m); err != nil {
		panic(err)
	}
	log.Printf("Got msg: %+v", m)
	var i interface{}
	if err := cbor.Unmarshal(b, &i); err != nil {
		panic(err)
	}
	log.Printf("Got itf: %+v", i)
	bar := []byte("bar")
	m = WSMessage{
		Updates: map[string]*[]byte{
			"foo": &bar,
		},
	}
	b, err = cbor.Marshal(m)
	if err != nil {
		panic(err)
	}
	log.Printf("Made msg: %s", hex.EncodeToString(b))
	if err = cbor.Unmarshal(b, &m); err != nil {
		panic(err)
	}
	log.Printf("Decoded ourselves to: %+v", m)
}
