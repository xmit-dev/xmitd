package internal

import (
	"github.com/xmit-co/xmit/protocol"
)

type Domain struct {
	AppID uint64 `cbor:"1,keyasint"`
}

type App struct {
	AccountID  uint64         `cbor:"1,keyasint"`
	Name       string         `cbor:"2,keyasint"`
	Bundle     *protocol.Hash `cbor:"3,keyasint"`
	PrevBundle *protocol.Hash `cbor:"4,keyasint,omitempty"`
}

type Account struct {
	Name string `cbor:"1,keyasint"`
}

type User struct {
}
