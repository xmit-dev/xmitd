package model

import (
	"context"
	"fmt"
	"github.com/fxamacker/cbor/v2"
	"github.com/xmit-co/xmit/protocol"
	etcdc "go.etcd.io/etcd/client/v3"
	"time"
)

// ACME challenge is stored at /A/key -> token

// Domain is stored at /d/{Name}
type Domain struct {
	Name   string `cbor:"1,keyasint,omitempty"`
	TeamID uint64 `cbor:"2,keyasint,omitempty"`
	SiteID uint64 `cbor:"3,keyasint,omitempty"`
}

type SiteSettings struct {
	PublishInstantly bool   `cbor:"1,keyasint,omitempty"`
	ExpireAfter      uint   `cbor:"2,keyasint,omitempty"`
	Password         string `cbor:"3,keyasint,omitempty"`
}

// Site is stored at /s/{ID}
type Site struct {
	ID       uint64           `cbor:"1,keyasint,omitempty"`
	TeamID   uint64           `cbor:"2,keyasint,omitempty"`
	Name     string           `cbor:"3,keyasint,omitempty"`
	Settings *SiteSettings    `cbor:"4,keyasint,omitempty"`
	Active   []*protocol.Hash `cbor:"5,keyasint,omitempty"`
}

// Upload is stored at /s/{SiteID}/r/{ID}
type Upload struct {
	ID     uint64           `cbor:"1,keyasint,omitempty"`
	Bundle []*protocol.Hash `cbor:"2,keyasint,omitempty"`
	At     uint64           `cbor:"3,keyasint,omitempty"`
	By     uint64           `cbor:"4,keyasint,omitempty"`
}

// Launch is stored at /s/{SiteID}/l/{ID}
type Launch struct {
	ID       uint64 `cbor:"1,keyasint,omitempty"`
	UploadID uint64 `cbor:"2,keyasint,omitempty"`
	At       uint64 `cbor:"3,keyasint,omitempty"`
	By       uint64 `cbor:"4,keyasint,omitempty"`
}

// Team is stored at /t/{ID}
type Team struct {
	ID              uint64              `cbor:"1,keyasint,omitempty"`
	Name            string              `cbor:"2,keyasint,omitempty"`
	Sites           map[uint64]struct{} `cbor:"3,keyasint,omitempty"`
	Users           map[uint64]struct{} `cbor:"4,keyasint,omitempty"`
	APIKeys         map[string]CredInfo `cbor:"5,keyasint,omitempty"`
	DefaultSettings *SiteSettings       `cbor:"6,keyasint,omitempty"`
}

type UserCred struct {
	ID string `cbor:"1,keyasint,omitempty"`
	Pk string `cbor:"2,keyasint,omitempty"`
}

type CredInfo struct {
	CreatedAt time.Time `cbor:"1,keyasint,omitempty"`
	UpdatedAt time.Time `cbor:"2,keyasint,omitempty"`
}

// User is stored at /u/{ID}
type User struct {
	ID      uint64                `cbor:"1,keyasint,omitempty"`
	Name    string                `cbor:"2,keyasint,omitempty"`
	Teams   map[uint64]struct{}   `cbor:"3,keyasint,omitempty"`
	APIKeys map[string]CredInfo   `cbor:"4,keyasint,omitempty"`
	Creds   map[UserCred]CredInfo `cbor:"5,keyasint,omitempty"`
}

type APIKeyType uint8

const (
	OwnedByUser APIKeyType = iota
	OwnedByTeam
)

// Session is stored at /S/{base64(hash(ID))}
type Session struct {
	ID   []byte  `cbor:"1,keyasint,omitempty"`
	User *uint64 `cbor:"2,keyasint,omitempty"`
}

// APIKeyLookup is stored at /a/{key}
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

func GetTeam(ctx context.Context, etcd *etcdc.Client, id uint64) (*Team, int64, error) {
	kvs, err := etcd.Get(ctx, fmt.Sprintf("/t/%d", id))
	if err != nil {
		return nil, 0, err
	}
	if len(kvs.Kvs) == 0 {
		return nil, 0, nil
	}
	var t Team
	if err := cbor.Unmarshal(kvs.Kvs[0].Value, &t); err != nil {
		return nil, 0, err
	}
	return &t, kvs.Kvs[0].ModRevision, nil
}

func GetUser(ctx context.Context, etcd *etcdc.Client, id uint64) (*User, error) {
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

func GetSite(ctx context.Context, etcd *etcdc.Client, id uint64) (*Site, error) {
	kvs, err := etcd.Get(ctx, fmt.Sprintf("/s/%d", id))
	if err != nil {
		return nil, err
	}
	if len(kvs.Kvs) == 0 {
		return nil, nil
	}
	var s Site
	if err := cbor.Unmarshal(kvs.Kvs[0].Value, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

func GetDomain(etcd *etcdc.Client, dom string) (*Domain, error) {
	kvs, err := etcd.Get(context.Background(), fmt.Sprintf("/d/%s", dom))
	if err != nil {
		return nil, err
	}
	if len(kvs.Kvs) == 0 {
		return nil, nil
	}
	var d Domain
	if err := cbor.Unmarshal(kvs.Kvs[0].Value, &d); err != nil {
		return nil, err
	}
	return &d, nil
}

func LookupAPIKey(ctx context.Context, etcd *etcdc.Client, key string) (*APIKeyLookup, error) {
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

func CreateAPIKeyLookup(ctx context.Context, etcd *etcdc.Client, key string, a *APIKeyLookup) error {
	b, err := cbor.Marshal(a)
	if err != nil {
		return err
	}
	_, err = etcd.Put(ctx, fmt.Sprintf("/a/%s", key), string(b))
	return err
}

func CreateUser(ctx context.Context, etcd *etcdc.Client, u *User) error {
	b, err := cbor.Marshal(u)
	if err != nil {
		return err
	}
	_, err = etcd.Put(ctx, fmt.Sprintf("/u/%d", u.ID), string(b))
	return err
}

func CreateTeam(ctx context.Context, etcd *etcdc.Client, t *Team) error {
	b, err := cbor.Marshal(t)
	if err != nil {
		return err
	}
	_, err = etcd.Put(ctx, fmt.Sprintf("/t/%d", t.ID), string(b))
	return err
}

func CreateSite(ctx context.Context, etcd *etcdc.Client, s *Site) error {
	b, err := cbor.Marshal(s)
	if err != nil {
		return err
	}
	_, err = etcd.Put(ctx, fmt.Sprintf("/s/%d", s.ID), string(b))
	return err
}

func CreateDomain(ctx context.Context, etcd *etcdc.Client, d *Domain) error {
	b, err := cbor.Marshal(d)
	if err != nil {
		return err
	}
	_, err = etcd.Put(ctx, fmt.Sprintf("/d/%s", d.Name), string(b))
	return err
}
