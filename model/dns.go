package model

type DNSStorageEntry struct {
	Destinations []string `cbor:"1,keyasint,omitempty"`
	Password     string   `cbor:"2,keyasint,omitempty"`
}
