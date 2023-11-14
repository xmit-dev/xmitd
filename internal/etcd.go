package internal

import (
	"github.com/xmit-co/xmit/protocol"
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
	ID    uint64                    `cbor:"1,keyasint,omitempty"`
	Name  string                    `cbor:"2,keyasint,omitempty"`
	Teams map[uint64]struct{}       `cbor:"3,keyasint,omitempty"`
	Creds map[UserCred]UserCredInfo `cbor:"4,keyasint,omitempty"`
}

// APIKeyLookup is stored at /a/{id}
type APIKeyLookup struct {
	TeamID uint64 `cbor:"1,keyasint,omitempty"`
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
