package auth

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/fxamacker/cbor/v2"
	"github.com/fxamacker/webauthn"
	"github.com/xmit-co/xmit.co/model"
	"github.com/xmit-co/xmit.co/shared"
	etcdc "go.etcd.io/etcd/client/v3"
)

func ExtractCredsFromEnrollment(e *model.Enrollment) (string, *webauthn.Credential, error) {
	ao := model.AttestationObject{}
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

func VerifySignIn(ctx context.Context, etcd *etcdc.Client, in model.Signin) (uint64, error) {
	authEnrollment, err := model.GetAuthenticatedEnrollment(ctx, etcd, in.ID)
	if err != nil {
		return 0, err
	}
	if authEnrollment == nil {
		return 0, errors.New("authenticated enrollment not found")
	}
	id, creds, err := ExtractCredsFromEnrollment(&authEnrollment.Enrollment)
	if err != nil {
		return 0, err
	}
	if id != in.ID {
		return 0, errors.New("invalid enrollment")
	}
	if err = verifyForChallengeAndOrigin(ctx, etcd, in.ClientJSONData); err != nil {
		return 0, err
	}

	cdHash := sha256.Sum256(in.ClientJSONData)
	message := make([]byte, len(in.AuthenticatorData)+len(cdHash))
	copy(message, in.AuthenticatorData)
	copy(message[len(in.AuthenticatorData):], cdHash[:])
	if err := creds.Verify(message, in.Signature); err != nil {
		return 0, fmt.Errorf("could not verify credential: %v", err)
	}
	return authEnrollment.UserID, nil
}

type ClientJSONData struct {
	Type      string `json:"type"`
	Challenge string `json:"challenge"`
	Origin    string `json:"origin"`
}

func verifyForChallengeAndOrigin(ctx context.Context, etcd *etcdc.Client, bytes []byte) error {
	var clientJSONData ClientJSONData
	if err := json.Unmarshal(bytes, &clientJSONData); err != nil {
		return fmt.Errorf("could not unmarshal client JSON data: %v", err)
	}
	if clientJSONData.Type != "webauthn.get" {
		return errors.New("invalid type")
	}
	if clientJSONData.Origin != "https://"+shared.OurDomain && clientJSONData.Origin != "https://localhost:5173" {
		return errors.New("invalid origin")
	}
	challenge, err := model.GetAndDeleteChallenge(ctx, etcd, clientJSONData.Challenge)
	if err != nil {
		return fmt.Errorf("could not get challenge: %v", err)
	}
	if challenge == nil {
		return errors.New("challenge not found")
	}
	if challenge.Payload != clientJSONData.Challenge {
		return errors.New("invalid challenge")
	}
	return nil
}
