package model

import (
	"context"
	"encoding/base64"
	"fmt"
	"github.com/fxamacker/cbor/v2"
	"github.com/xmit-co/xmit.co/encoding"
	"github.com/xmit-co/xmit.co/shared"
	"github.com/xmit-co/xmit/protocol"
	"github.com/zeebo/blake3"
	etcdc "go.etcd.io/etcd/client/v3"
	"time"
)

const (
	LaunchLookbackCount   = 5
	LaunchFallthroughTime = -10 * time.Minute
)

// ACME challenge is stored at /A/key -> token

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

// Domain is stored at /d/{Name}
type Domain struct {
	Name   string `cbor:"1,keyasint,omitempty"`
	SiteID uint64 `cbor:"3,keyasint,omitempty"`
	// Only set for x.x.xmit.co domains
	Bundle *protocol.Hash `cbor:"4,keyasint,omitempty"`
}

type SiteSettings struct {
	PublishInstantly bool   `cbor:"1,keyasint,omitempty"`
	Password         string `cbor:"2,keyasint,omitempty"`
}

// Site is stored at /s/{ID}
type Site struct {
	ID       uint64              `cbor:"1,keyasint,omitempty"`
	TeamID   uint64              `cbor:"2,keyasint,omitempty"`
	Name     string              `cbor:"3,keyasint,omitempty"`
	Settings SiteSettings        `cbor:"4,keyasint,omitempty"`
	Domains  map[string]struct{} `cbor:"5,keyasint,omitempty"`
	Uploads  map[uint64]struct{} `cbor:"6,keyasint,omitempty"`
	Launches map[uint64]struct{} `cbor:"7,keyasint,omitempty"`
}

// Upload is stored at /s/{SiteID}/u/{ID}
type Upload struct {
	ID     uint64        `cbor:"1,keyasint,omitempty"`
	Bundle protocol.Hash `cbor:"2,keyasint,omitempty"`
	At     time.Time     `cbor:"3,keyasint,omitempty"`
	By     uint64        `cbor:"4,keyasint,omitempty"`
	SiteID uint64        `cbor:"5,keyasint,omitempty"`
}

// Launch is stored at /s/{SiteID}/l/{ID}
type Launch struct {
	ID       uint64    `cbor:"1,keyasint,omitempty"`
	UploadID uint64    `cbor:"2,keyasint,omitempty"`
	At       time.Time `cbor:"3,keyasint,omitempty"`
	By       uint64    `cbor:"4,keyasint,omitempty"`
	SiteID   uint64    `cbor:"5,keyasint,omitempty"`
}

// Team is stored at /t/{ID}
type Team struct {
	ID              uint64                     `cbor:"1,keyasint,omitempty"`
	Name            string                     `cbor:"2,keyasint,omitempty"`
	Sites           map[uint64]struct{}        `cbor:"3,keyasint,omitempty"`
	Users           map[uint64]struct{}        `cbor:"4,keyasint,omitempty"`
	APIKeys         map[protocol.Hash]CredInfo `cbor:"5,keyasint,omitempty"`
	DefaultSettings SiteSettings               `cbor:"6,keyasint,omitempty"`
	Invites         map[string]struct{}        `cbor:"7,keyasint,omitempty"`
}

// Invite is stored at /i/{ID}
type Invite struct {
	ID             string    `cbor:"1,keyasint,omitempty"`
	TeamID         uint64    `cbor:"2,keyasint,omitempty"`
	CreatedAt      time.Time `cbor:"3,keyasint,omitempty"`
	CreatingUserID uint64    `cbor:"4,keyasint,omitempty"`
}

type CredInfo struct {
	Name                string        `cbor:"1,keyasint,omitempty"`
	CreatedAt           time.Time     `cbor:"2,keyasint,omitempty"`
	CreatedBy           uint64        `cbor:"3,keyasint,omitempty"`
	CreatingSessionHash protocol.Hash `cbor:"4,keyasint,omitempty"`
}

// User is stored at /u/{ID}
type User struct {
	ID      uint64                     `cbor:"1,keyasint,omitempty"`
	Name    string                     `cbor:"2,keyasint,omitempty"`
	Teams   map[uint64]struct{}        `cbor:"3,keyasint,omitempty"`
	APIKeys map[protocol.Hash]CredInfo `cbor:"4,keyasint,omitempty"`
	WebKeys map[string]CredInfo        `cbor:"5,keyasint,omitempty"`
	Phone   string                     `cbor:"6,keyasint,omitempty"`
	Email   string                     `cbor:"7,keyasint,omitempty"`
}

type APIKeyType uint8

const (
	OwnedByUser APIKeyType = iota
	OwnedByTeam
)

// Session is stored at /S/{hash(ID)}
type Session struct {
	UserID         uint64                   `cbor:"1,keyasint,omitempty"`
	CreatedAPIKeys map[protocol.Hash]string `cbor:"2,keyasint,omitempty"`
	CreatedAt      time.Time                `cbor:"3,keyasint,omitempty"`
}

// APIKeyLookup is stored at /a/{key}
type APIKeyLookup struct {
	Type  APIKeyType `cbor:"1,keyasint,omitempty"`
	Owner uint64     `cbor:"2,keyasint,omitempty"`
}

// AuthenticatedEnrollment is stored at /e/{id}
type AuthenticatedEnrollment struct {
	UserID     uint64     `cbor:"1,keyasint,omitempty"`
	Enrollment Enrollment `cbor:"2,keyasint,omitempty"`
}

// Challenge for webauthn is stored at /h/{payload}
type Challenge struct {
	Payload string `cbor:"1,keyasint,omitempty"`
}

func GetAndDeleteChallenge(ctx context.Context, etcd *etcdc.Client, challenge string) (*Challenge, error) {
	k := fmt.Sprintf("/h/%s", challenge)
	kvs, err := etcd.Get(ctx, k, etcdc.WithSerializable())
	if err != nil {
		return nil, fmt.Errorf("etcd read failed: %v", err)
	}
	if len(kvs.Kvs) == 0 {
		return nil, nil
	}
	if _, err = etcd.Delete(ctx, k); err != nil {
		return nil, fmt.Errorf("etcd delete failed: %v", err)
	}
	var c Challenge
	if err := cbor.Unmarshal(kvs.Kvs[0].Value, &c); err != nil {
		return nil, fmt.Errorf("cbor unmarshal failed: %v", err)
	}
	return &c, nil
}

func GetAuthenticatedEnrollment(ctx context.Context, etcd *etcdc.Client, id string) (*AuthenticatedEnrollment, error) {
	kvs, err := etcd.Get(ctx, fmt.Sprintf("/e/%s", id), etcdc.WithSerializable())
	if err != nil {
		return nil, fmt.Errorf("etcd read failed: %v", err)
	}
	if len(kvs.Kvs) == 0 {
		return nil, nil
	}
	var e AuthenticatedEnrollment
	if err := cbor.Unmarshal(kvs.Kvs[0].Value, &e); err != nil {
		return nil, fmt.Errorf("cbor unmarshal failed: %v", err)
	}
	return &e, nil
}

func GetSession(ctx context.Context, etcd *etcdc.Client, hash protocol.Hash) (*Session, int64, error) {
	if hash == (protocol.Hash{}) {
		return nil, 0, nil
	}
	kvs, err := etcd.Get(ctx, fmt.Sprintf("/S/%s", base64.RawURLEncoding.EncodeToString(hash[:])), etcdc.WithSerializable())
	if err != nil {
		return nil, 0, fmt.Errorf("etcd read failed: %v", err)
	}
	if len(kvs.Kvs) == 0 {
		return nil, 0, nil
	}
	var s Session
	if err := cbor.Unmarshal(kvs.Kvs[0].Value, &s); err != nil {
		return nil, 0, fmt.Errorf("cbor unmarshal failed: %v", err)
	}
	return &s, kvs.Kvs[0].ModRevision, nil
}

func GetInvite(ctx context.Context, etcd *etcdc.Client, id string) (*Invite, error) {
	kvs, err := etcd.Get(ctx, fmt.Sprintf("/i/%s", id), etcdc.WithSerializable())
	if err != nil {
		return nil, fmt.Errorf("etcd read failed: %v", err)
	}
	if len(kvs.Kvs) == 0 {
		return nil, nil
	}
	var i Invite
	if err := cbor.Unmarshal(kvs.Kvs[0].Value, &i); err != nil {
		return nil, fmt.Errorf("cbor unmarshal failed: %v", err)
	}
	return &i, nil
}

func GetUser(ctx context.Context, etcd *etcdc.Client, id uint64) (*User, int64, error) {
	kvs, err := etcd.Get(ctx, fmt.Sprintf("/u/%d", id), etcdc.WithSerializable())
	if err != nil {
		return nil, 0, fmt.Errorf("etcd read failed: %v", err)
	}
	if len(kvs.Kvs) == 0 {
		return nil, 0, nil
	}
	var u User
	v := kvs.Kvs[0]
	if err := cbor.Unmarshal(v.Value, &u); err != nil {
		return nil, 0, fmt.Errorf("cbor unmarshal failed: %v", err)
	}
	return &u, v.ModRevision, nil
}

func GetTeam(ctx context.Context, etcd *etcdc.Client, id uint64) (*Team, int64, error) {
	kvs, err := etcd.Get(ctx, fmt.Sprintf("/t/%d", id), etcdc.WithSerializable())
	if err != nil {
		return nil, 0, fmt.Errorf("etcd read failed: %v", err)
	}
	if len(kvs.Kvs) == 0 {
		return nil, 0, nil
	}
	var t Team
	if err := cbor.Unmarshal(kvs.Kvs[0].Value, &t); err != nil {
		return nil, 0, fmt.Errorf("cbor unmarshal failed: %v", err)
	}
	return &t, kvs.Kvs[0].ModRevision, nil
}

func GetSite(ctx context.Context, etcd *etcdc.Client, id uint64) (*Site, int64, error) {
	kvs, err := etcd.Get(ctx, fmt.Sprintf("/s/%d", id), etcdc.WithSerializable())
	if err != nil {
		return nil, 0, fmt.Errorf("etcd read failed: %v", err)
	}
	if len(kvs.Kvs) == 0 {
		return nil, 0, nil
	}
	var s Site
	if err := cbor.Unmarshal(kvs.Kvs[0].Value, &s); err != nil {
		return nil, 0, fmt.Errorf("cbor unmarshal failed: %v", err)
	}
	return &s, kvs.Kvs[0].ModRevision, nil
}

func GetDomain(ctx context.Context, etcd *etcdc.Client, dom string) (*Domain, int64, error) {
	kvs, err := etcd.Get(ctx, fmt.Sprintf("/d/%s", dom), etcdc.WithSerializable())
	if err != nil {
		return nil, 0, fmt.Errorf("etcd read failed: %v", err)
	}
	if len(kvs.Kvs) == 0 {
		return nil, 0, nil
	}
	var d Domain
	if err := cbor.Unmarshal(kvs.Kvs[0].Value, &d); err != nil {
		return nil, 0, fmt.Errorf("cbor unmarshal failed: %v", err)
	}
	return &d, kvs.Kvs[0].ModRevision, nil
}

// GetUpload uses serializable read for performance
func GetUpload(ctx context.Context, etcd *etcdc.Client, siteID uint64, id uint64) (*Upload, error) {
	kvs, err := etcd.Get(ctx, fmt.Sprintf("/s/%d/u/%d", siteID, id), etcdc.WithSerializable())
	if err != nil {
		return nil, fmt.Errorf("etcd read failed: %v", err)
	}
	if len(kvs.Kvs) == 0 {
		return nil, nil
	}
	var u Upload
	if err := cbor.Unmarshal(kvs.Kvs[0].Value, &u); err != nil {
		return nil, fmt.Errorf("cbor unmarshal failed: %v", err)
	}
	return &u, nil
}

func GetLastUpload(ctx context.Context, etcd *etcdc.Client, siteID uint64) (*Upload, error) {
	res, err := etcd.Get(ctx, fmt.Sprintf("/s/%d/u/", siteID), etcdc.WithPrefix(), etcdc.WithSort(etcdc.SortByCreateRevision, etcdc.SortDescend), etcdc.WithLimit(1))
	if err != nil {
		return nil, fmt.Errorf("etcd read failed: %v", err)
	}
	if len(res.Kvs) == 0 {
		return nil, nil
	}
	var u Upload
	if err := cbor.Unmarshal(res.Kvs[0].Value, &u); err != nil {
		return nil, fmt.Errorf("cbor unmarshal failed: %v", err)
	}
	return &u, nil
}

func GetLastLaunch(ctx context.Context, etcd *etcdc.Client, siteID uint64) (*Launch, error) {
	res, err := etcd.Get(ctx, fmt.Sprintf("/s/%d/l/", siteID), etcdc.WithPrefix(), etcdc.WithSort(etcdc.SortByCreateRevision, etcdc.SortDescend), etcdc.WithLimit(1))
	if err != nil {
		return nil, fmt.Errorf("etcd read failed: %v", err)
	}
	if len(res.Kvs) == 0 {
		return nil, nil
	}
	var l Launch
	if err := cbor.Unmarshal(res.Kvs[0].Value, &l); err != nil {
		return nil, fmt.Errorf("cbor unmarshal failed: %v", err)
	}
	return &l, nil
}

// GetActiveBundles uses serializable reads for performance
func GetActiveBundles(ctx context.Context, etcd *etcdc.Client, siteID uint64) ([]protocol.Hash, error) {
	now := time.Now()
	limit := now.Add(LaunchFallthroughTime)

	res, err := etcd.Get(ctx, fmt.Sprintf("/s/%d/l/", siteID), etcdc.WithPrefix(), etcdc.WithSort(etcdc.SortByCreateRevision, etcdc.SortDescend), etcdc.WithLimit(LaunchLookbackCount), etcdc.WithSerializable())
	if err != nil {
		return nil, fmt.Errorf("etcd read failed: %v", err)
	}

	var uploads []uint64
	seenUploads := make(map[uint64]struct{})
	for _, kv := range res.Kvs {
		var l Launch
		if err := cbor.Unmarshal(kv.Value, &l); err != nil {
			return nil, fmt.Errorf("cbor unmarshal failed: %v", err)
		}

		if _, ok := seenUploads[l.UploadID]; !ok {
			seenUploads[l.UploadID] = struct{}{}
			uploads = append(uploads, l.UploadID)
		}

		if l.At.Before(limit) {
			break
		}
	}

	var bundles []protocol.Hash
	seenBundles := make(map[protocol.Hash]struct{})
	for _, id := range uploads {
		upload, err := GetUpload(ctx, etcd, siteID, id)
		if err != nil {
			return nil, fmt.Errorf("get upload failed: %v", err)
		}
		if upload == nil {
			continue
		}
		if _, ok := seenBundles[upload.Bundle]; !ok {
			seenBundles[upload.Bundle] = struct{}{}
			bundles = append(bundles, upload.Bundle)
		}
	}
	return bundles, nil
}

func LookupAPIKey(ctx context.Context, etcd *etcdc.Client, key string) (*APIKeyLookup, error) {
	hash := protocol.Hash(blake3.Sum256([]byte(key)))
	return LookupAPIKeyByHash(ctx, etcd, hash)
}

func LookupAPIKeyByHash(ctx context.Context, etcd *etcdc.Client, hash protocol.Hash) (*APIKeyLookup, error) {
	kvs, err := etcd.Get(ctx, fmt.Sprintf("/a/%s", base64.RawURLEncoding.EncodeToString(hash[:])))
	if err != nil {
		return nil, fmt.Errorf("etcd read failed: %v", err)
	}
	if len(kvs.Kvs) == 0 {
		return nil, nil
	}
	var a APIKeyLookup
	if err := cbor.Unmarshal(kvs.Kvs[0].Value, &a); err != nil {
		return nil, fmt.Errorf("cbor unmarshal failed: %v", err)
	}
	return &a, nil
}

func CreateAPIKeyLookup(ctx context.Context, etcd *etcdc.Client, keyHash protocol.Hash, a *APIKeyLookup) error {
	b, err := encoding.Mode.Marshal(a)
	if err != nil {
		return fmt.Errorf("cbor marshal failed: %v", err)
	}
	_, err = etcd.Put(ctx, fmt.Sprintf("/a/%s", base64.RawURLEncoding.EncodeToString(keyHash[:])), string(b))
	if err != nil {
		return fmt.Errorf("etcd write failed: %v", err)
	}
	return nil
}

func CreateUser(ctx context.Context, etcd *etcdc.Client, u *User) error {
	b, err := encoding.Mode.Marshal(u)
	if err != nil {
		return fmt.Errorf("cbor marshal failed: %v", err)
	}
	_, err = etcd.Put(ctx, fmt.Sprintf("/u/%d", u.ID), string(b))
	if err != nil {
		return fmt.Errorf("etcd write failed: %v", err)
	}
	return nil
}

func CreateTeam(ctx context.Context, etcd *etcdc.Client, t *Team) error {
	b, err := encoding.Mode.Marshal(t)
	if err != nil {
		return fmt.Errorf("cbor marshal failed: %v", err)
	}
	_, err = etcd.Put(ctx, fmt.Sprintf("/t/%d", t.ID), string(b))
	if err != nil {
		return fmt.Errorf("etcd write failed: %v", err)
	}
	return nil
}

func CreateSite(ctx context.Context, etcd *etcdc.Client, s *Site) error {
	b, err := encoding.Mode.Marshal(s)
	if err != nil {
		return fmt.Errorf("cbor marshal failed: %v", err)
	}
	_, err = etcd.Put(ctx, fmt.Sprintf("/s/%d", s.ID), string(b))
	if err != nil {
		return fmt.Errorf("etcd write failed: %v", err)
	}
	return nil
}

func CreateDomain(ctx context.Context, etcd *etcdc.Client, d *Domain) error {
	b, err := encoding.Mode.Marshal(d)
	if err != nil {
		return fmt.Errorf("cbor marshal failed: %v", err)
	}
	_, err = etcd.Put(ctx, fmt.Sprintf("/d/%s", d.Name), string(b))
	if err != nil {
		return fmt.Errorf("etcd write failed: %v", err)
	}
	return nil
}

func CreateUpload(ctx context.Context, etcd *etcdc.Client, siteID uint64, u *Upload) error {
	b, err := encoding.Mode.Marshal(u)
	if err != nil {
		return fmt.Errorf("cbor marshal failed: %v", err)
	}
	dom := Domain{
		Name:   fmt.Sprintf("%d.%d.%s", u.ID, siteID, shared.OurDomain),
		SiteID: siteID,
		Bundle: &(u.Bundle),
	}
	db, err := encoding.Mode.Marshal(dom)
	if err != nil {
		return fmt.Errorf("cbor marshal failed: %v", err)
	}
	for {
		site, sm, err := GetSite(ctx, etcd, siteID)
		if err != nil {
			return fmt.Errorf("get site failed: %v", err)
		}
		if site == nil {
			return fmt.Errorf("site not found")
		}
		if site.Uploads == nil {
			site.Uploads = make(map[uint64]struct{})
		}
		site.Uploads[u.ID] = struct{}{}
		sb, err := encoding.Mode.Marshal(site)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}
		siteKey := fmt.Sprintf("/s/%d", siteID)
		txn, err := etcd.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(siteKey), "=", sm)).
			Then(etcdc.OpPut(siteKey, string(sb)),
				etcdc.OpPut(fmt.Sprintf("/s/%d/u/%d", siteID, u.ID), string(b)),
				etcdc.OpPut(fmt.Sprintf("/d/%s", dom.Name), string(db))).
			Commit()
		if err != nil {
			return fmt.Errorf("etcd write failed: %v", err)
		}
		if txn.Succeeded {
			break
		}
	}
	return nil
}

func CreateLaunch(ctx context.Context, etcd *etcdc.Client, siteID uint64, l *Launch) error {
	b, err := encoding.Mode.Marshal(l)
	if err != nil {
		return fmt.Errorf("cbor marshal failed: %v", err)
	}
	for {
		site, sm, err := GetSite(ctx, etcd, siteID)
		if err != nil {
			return fmt.Errorf("get site failed: %v", err)
		}
		if site == nil {
			return fmt.Errorf("site not found")
		}
		if site.Launches == nil {
			site.Launches = make(map[uint64]struct{})
		}
		site.Launches[l.ID] = struct{}{}
		sb, err := encoding.Mode.Marshal(site)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}
		siteKey := fmt.Sprintf("/s/%d", siteID)
		txn, err := etcd.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(siteKey), "=", sm)).
			Then(etcdc.OpPut(siteKey, string(sb)),
				etcdc.OpPut(fmt.Sprintf("/s/%d/l/%d", siteID, l.ID), string(b))).
			Commit()
		if err != nil {
			return fmt.Errorf("etcd write failed: %v", err)
		}
		if txn.Succeeded {
			break
		}
	}
	return nil
}

func CreateChallenge(ctx context.Context, etcd *etcdc.Client, payload string, c *Challenge) error {
	b, err := encoding.Mode.Marshal(c)
	if err != nil {
		return fmt.Errorf("cbor marshal failed: %v", err)
	}
	r, err := etcd.Lease.Grant(ctx, 600)
	if err != nil {
		return fmt.Errorf("etcd lease failed: %v", err)
	}
	_, err = etcd.Put(ctx, fmt.Sprintf("/h/%s", payload), string(b), etcdc.WithLease(r.ID))
	if err != nil {
		return fmt.Errorf("etcd write failed: %v", err)
	}
	return nil
}

func UpsertSession(ctx context.Context, etcd *etcdc.Client, sessionHash protocol.Hash, session *Session) error {
	b, err := encoding.Mode.Marshal(session)
	if err != nil {
		return fmt.Errorf("cbor marshal failed: %v", err)
	}
	_, err = etcd.Put(ctx, fmt.Sprintf("/S/%s", base64.RawURLEncoding.EncodeToString(sessionHash[:])), string(b))
	if err != nil {
		return fmt.Errorf("etcd write failed: %v", err)
	}
	return nil
}

func DeleteSession(ctx context.Context, etcd *etcdc.Client, sessionHash protocol.Hash) error {
	_, err := etcd.Delete(ctx, fmt.Sprintf("/S/%s", base64.RawURLEncoding.EncodeToString(sessionHash[:])))
	if err != nil {
		return fmt.Errorf("etcd delete failed: %v", err)
	}
	return nil
}
