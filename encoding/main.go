package encoding

import "github.com/fxamacker/cbor/v2"

var (
	Mode cbor.EncMode
)

func init() {
	opts := cbor.CanonicalEncOptions()
	opts.IndefLength = cbor.IndefLengthForbidden
	var err error
	if Mode, err = opts.EncMode(); err != nil {
		panic(err)
	}
}
