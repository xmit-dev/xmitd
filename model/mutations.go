package model

type UserMutation struct {
	Name  *string `cbor:"2,keyasint,omitempty"`
	Phone *string `cbor:"6,keyasint,omitempty"`
	Email *string `cbor:"7,keyasint,omitempty"`
}
