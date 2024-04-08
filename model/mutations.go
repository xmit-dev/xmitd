package model

import (
	"context"
	"fmt"
	"github.com/fxamacker/cbor/v2"
	"github.com/xmit-co/xmit.co/encoding"
	etcdc "go.etcd.io/etcd/client/v3"
)

type UserMutation struct {
	Name  *string `cbor:"2,keyasint,omitempty"`
	Phone *string `cbor:"6,keyasint,omitempty"`
	Email *string `cbor:"7,keyasint,omitempty"`
}

func UpdateUser(ctx context.Context, etcd *etcdc.Client, userID uint64, bytes []byte) error {
	var mutation UserMutation
	if err := cbor.Unmarshal(bytes, &mutation); err != nil {
		return fmt.Errorf("could not unmarshal mutation: %w", err)
	}
	for {
		u, mtime, err := GetUser(ctx, etcd, userID)
		if err != nil {
			return fmt.Errorf("could not get user: %w", err)
		}
		if mutation.Name != nil {
			u.Name = *mutation.Name
		}
		if mutation.Phone != nil {
			u.Phone = *mutation.Phone
		}
		if mutation.Email != nil {
			u.Email = *mutation.Email
		}
		b, err := encoding.Mode.Marshal(u)
		if err != nil {
			return fmt.Errorf("could not marshal user: %w", err)
		}
		key := fmt.Sprintf("/u/%d", userID)
		r, err := etcd.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(key), "=", mtime)).
			Then(etcdc.OpPut(key, string(b))).
			Commit()
		if err != nil {
			return fmt.Errorf("could not commit txn: %w", err)
		}
		if r.Succeeded {
			return nil
		}
	}
}
