package auth

import (
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/fxamacker/cbor/v2"
	"github.com/fxamacker/webauthn"
)

type Enrollment struct {
	ID                string `cbor:"1,keyasint"`
	AttestationObject []byte `cbor:"2,keyasint"`
}

type AttestationObject struct {
	AuthnData []byte          `cbor:"authData"`
	Fmt       string          `cbor:"fmt"`
	AttStmt   cbor.RawMessage `cbor:"attStmt"`
}

type Signin struct {
	ID                string `cbor:"1,keyasint"`
	ClientJSONData    []byte `cbor:"2,keyasint"`
	AuthenticatorData []byte `cbor:"3,keyasint"`
	Signature         []byte `cbor:"4,keyasint"`
}

func ExtractCredsFromEnrollment(e *Enrollment) (string, *webauthn.Credential, error) {
	ao := AttestationObject{}
	if err := cbor.Unmarshal(e.AttestationObject, &ao); err != nil {
		return "", nil, fmt.Errorf("could not unmarshal attestation object: %v", err)
	}
	if len(ao.AuthnData) < 55 {
		return "", nil, errors.New("authenticator data is too short")
	}
	flags := ao.AuthnData[32]
	cd := (flags & 0x40) > 0 // AT: flags bit 6.
	if !cd {
		return "", nil, errors.New("credential data not included")
	}
	idLength := binary.BigEndian.Uint16(ao.AuthnData[53:55])
	cred, _, err := webauthn.ParseCredential(ao.AuthnData[55+idLength:])
	if err != nil {
		return "", nil, fmt.Errorf("could not parse credential: %v", err)
	}
	return e.ID, cred, nil
}
