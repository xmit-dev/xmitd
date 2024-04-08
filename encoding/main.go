package encoding

import "github.com/fxamacker/cbor/v2"

var (
	Mode cbor.EncMode
)

func init() {
	var err error
	if Mode, err = cbor.CanonicalEncOptions().EncMode(); err != nil {
		panic(err)
	}
}
