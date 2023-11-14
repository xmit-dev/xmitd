package model

import (
	"context"
	"fmt"
	"github.com/fxamacker/cbor/v2"
	"github.com/xmit-co/xmit/protocol"
	clientv3 "go.etcd.io/etcd/client/v3"
	"time"
)

// ACME challenge is stored at /A/key -> token

// Domain is stored at /d/{hostname}
type Domain struct {
	Name      string `cbor:"1,keyasint,omitempty"`
	AccountID uint64 `cbor:"2,keyasint,omitempty"`
	SiteID    uint64 `cbor:"3,keyasint,omitempty"`
}

type Deploy struct {
	ID       uint64        `cbor:"1,keyasint,omitempty"`
	At       uint64        `cbor:"2,keyasint,omitempty"`
	BundleID protocol.Hash `cbor:"3,keyasint,omitempty"`
}

type SiteSettings struct {
	PublishInstantly bool   `cbor:"1,keyasint,omitempty"`
	ExpireAfter      uint   `cbor:"2,keyasint,omitempty"`
	Password         string `cbor:"3,keyasint,omitempty"`
}

// Site is stored at /s/{id}
type Site struct {
	ID       uint64        `cbor:"1,keyasint,omitempty"`
	TeamID   uint64        `cbor:"2,keyasint,omitempty"`
	Name     string        `cbor:"3,keyasint,omitempty"`
	Settings *SiteSettings `cbor:"4,keyasint,omitempty"`
	Deploys  []*Deploy     `cbor:"5,keyasint,omitempty"`
}

type APIKeyInfo struct {
	CreatedAt time.Time `cbor:"1,keyasint,omitempty"`
}

// Team is stored at /t/{id}
type Team struct {
	ID              uint64                `cbor:"1,keyasint,omitempty"`
	Name            string                `cbor:"2,keyasint,omitempty"`
	Sites           map[uint64]struct{}   `cbor:"3,keyasint,omitempty"`
	Users           map[uint64]struct{}   `cbor:"4,keyasint,omitempty"`
	APIKeys         map[string]APIKeyInfo `cbor:"5,keyasint,omitempty"`
	DefaultSettings *SiteSettings         `cbor:"6,keyasint,omitempty"`
}

type UserCred struct {
	ID string `cbor:"1,keyasint,omitempty"`
	Pk string `cbor:"2,keyasint,omitempty"`
}

type UserCredInfo struct {
	CreatedAt time.Time `cbor:"1,keyasint,omitempty"`
	UpdatedAt time.Time `cbor:"2,keyasint,omitempty"`
}

// User is stored at /u/{id}
type User struct {
	ID      uint64                    `cbor:"1,keyasint,omitempty"`
	Name    string                    `cbor:"2,keyasint,omitempty"`
	Teams   map[uint64]struct{}       `cbor:"3,keyasint,omitempty"`
	APIKeys map[string]APIKeyInfo     `cbor:"4,keyasint,omitempty"`
	Creds   map[UserCred]UserCredInfo `cbor:"5,keyasint,omitempty"`
}

type APIKeyType uint8

const (
	OwnedByUser APIKeyType = iota
	OwnedByTeam
)

// APIKeyLookup is stored at /a/{id}
type APIKeyLookup struct {
	Type  APIKeyType `cbor:"1,keyasint,omitempty"`
	Owner uint64     `cbor:"2,keyasint,omitempty"`
}

// UserCredentialLookup is stored at /c/{id}
type UserCredentialLookup struct {
	UserID uint64 `cbor:"1,keyasint,omitempty"`
}

// Challenge for webauthn is stored at /C/{base64(hash(payload))}
type Challenge struct {
	Payload   [32]byte  `cbor:"1,keyasint,omitempty"`
	ExpiresAt time.Time `cbor:"2,keyasint,omitempty"`
}

func GetTeam(ctx context.Context, etcd *clientv3.Client, id uint64) (*Team, error) {
	kvs, err := etcd.Get(ctx, fmt.Sprintf("/t/%d", id))
	if err != nil {
		return nil, err
	}
	if len(kvs.Kvs) == 0 {
		return nil, nil
	}
	var t Team
	if err := cbor.Unmarshal(kvs.Kvs[0].Value, &t); err != nil {
		return nil, err
	}
	return &t, nil
}

func GetUser(ctx context.Context, etcd *clientv3.Client, id uint64) (*User, error) {
	kvs, err := etcd.Get(ctx, fmt.Sprintf("/u/%d", id))
	if err != nil {
		return nil, err
	}
	if len(kvs.Kvs) == 0 {
		return nil, nil
	}
	var u User
	if err := cbor.Unmarshal(kvs.Kvs[0].Value, &u); err != nil {
		return nil, err
	}
	return &u, nil
}

func LookupAPIKey(ctx context.Context, etcd *clientv3.Client, key string) (*APIKeyLookup, error) {
	kvs, err := etcd.Get(ctx, fmt.Sprintf("/a/%s", key))
	if err != nil {
		return nil, err
	}
	if len(kvs.Kvs) == 0 {
		return nil, nil
	}
	var a APIKeyLookup
	if err := cbor.Unmarshal(kvs.Kvs[0].Value, &a); err != nil {
		return nil, err
	}
	return &a, nil
}

func CreateAPIKeyLookup(ctx context.Context, etcd *clientv3.Client, key string, a *APIKeyLookup) error {
	b, err := cbor.Marshal(a)
	if err != nil {
		return err
	}
	_, err = etcd.Put(ctx, fmt.Sprintf("/a/%s", key), string(b))
	return err
}

func CreateUser(ctx context.Context, etcd *clientv3.Client, u *User) error {
	b, err := cbor.Marshal(u)
	if err != nil {
		return err
	}
	_, err = etcd.Put(ctx, fmt.Sprintf("/u/%d", u.ID), string(b))
	return err
}

func CreateTeam(ctx context.Context, etcd *clientv3.Client, t *Team) error {
	b, err := cbor.Marshal(t)
	if err != nil {
		return err
	}
	_, err = etcd.Put(ctx, fmt.Sprintf("/t/%d", t.ID), string(b))
	return err
}

func CreateSite(ctx context.Context, etcd *clientv3.Client, s *Site) error {
	b, err := cbor.Marshal(s)
	if err != nil {
		return err
	}
	_, err = etcd.Put(ctx, fmt.Sprintf("/s/%d", s.ID), string(b))
	return err
}

func CreateDomain(ctx context.Context, etcd *clientv3.Client, d *Domain) error {
	b, err := cbor.Marshal(d)
	if err != nil {
		return err
	}
	_, err = etcd.Put(ctx, fmt.Sprintf("/d/%s", d.Name), string(b))
	return err
}
