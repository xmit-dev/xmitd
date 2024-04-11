package model

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"fmt"
	"github.com/fxamacker/cbor/v2"
	"github.com/xmit-co/xmit.co/encoding"
	"github.com/xmit-co/xmit.co/etcd"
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
	Name   string         `cbor:"1,keyasint,omitempty"`
	TeamID uint64         `cbor:"2,keyasint,omitempty"`
	SiteID uint64         `cbor:"3,keyasint,omitempty"`
	Bundle *protocol.Hash `cbor:"4,keyasint,omitempty"`
}

type SiteSettings struct {
	PublishInstantly bool   `cbor:"1,keyasint,omitempty"`
	ExpireAfter      uint   `cbor:"2,keyasint,omitempty"`
	Password         string `cbor:"3,keyasint,omitempty"`
}

// Site is stored at /s/{ID}
type Site struct {
	ID       uint64       `cbor:"1,keyasint,omitempty"`
	TeamID   uint64       `cbor:"2,keyasint,omitempty"`
	Name     string       `cbor:"3,keyasint,omitempty"`
	Settings SiteSettings `cbor:"4,keyasint,omitempty"`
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
	Name              string    `cbor:"1,keyasint,omitempty"`
	CreatedAt         time.Time `cbor:"2,keyasint,omitempty"`
	CreatingUserID    uint64    `cbor:"3,keyasint,omitempty"`
	CreatingSessionID []byte    `cbor:"4,keyasint,omitempty"`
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

// Session is stored at /S/ID
type Session struct {
	UserID         uint64                   `cbor:"1,keyasint,omitempty"`
	CreatedAPIKeys map[protocol.Hash]string `cbor:"2,keyasint,omitempty"`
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

type NameOnlyUpdate struct {
	Name *string `cbor:"1,keyasint,omitempty"`
}

func GetAndDeleteChallenge(ctx context.Context, etcd *etcdc.Client, challenge string) (*Challenge, error) {
	k := fmt.Sprintf("/h/%s", challenge)
	kvs, err := etcd.Get(ctx, k)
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
	kvs, err := etcd.Get(ctx, fmt.Sprintf("/e/%s", id))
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

func GetSession(ctx context.Context, etcd *etcdc.Client, id []byte) (*Session, int64, error) {
	if len(id) == 0 {
		return nil, 0, nil
	}
	kvs, err := etcd.Get(ctx, fmt.Sprintf("/S/%s", base64.RawURLEncoding.EncodeToString(id)))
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
	kvs, err := etcd.Get(ctx, fmt.Sprintf("/i/%s", id))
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
	kvs, err := etcd.Get(ctx, fmt.Sprintf("/u/%d", id))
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
	kvs, err := etcd.Get(ctx, fmt.Sprintf("/t/%d", id))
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

func GetSite(ctx context.Context, etcd *etcdc.Client, id uint64) (*Site, error) {
	kvs, err := etcd.Get(ctx, fmt.Sprintf("/s/%d", id))
	if err != nil {
		return nil, fmt.Errorf("etcd read failed: %v", err)
	}
	if len(kvs.Kvs) == 0 {
		return nil, nil
	}
	var s Site
	if err := cbor.Unmarshal(kvs.Kvs[0].Value, &s); err != nil {
		return nil, fmt.Errorf("cbor unmarshal failed: %v", err)
	}
	return &s, nil
}

// GetDomain uses serializable read for performance
func GetDomain(ctx context.Context, etcd *etcdc.Client, dom string) (*Domain, error) {
	kvs, err := etcd.Get(ctx, fmt.Sprintf("/d/%s", dom), etcdc.WithSerializable())
	if err != nil {
		return nil, fmt.Errorf("etcd read failed: %v", err)
	}
	if len(kvs.Kvs) == 0 {
		return nil, nil
	}
	var d Domain
	if err := cbor.Unmarshal(kvs.Kvs[0].Value, &d); err != nil {
		return nil, fmt.Errorf("cbor unmarshal failed: %v", err)
	}
	return &d, nil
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

func GetLastLaunch(ctx context.Context, etcd *etcdc.Client, id uint64) (*Launch, error) {
	res, err := etcd.Get(ctx, fmt.Sprintf("/s/%d/l/", id), etcdc.WithPrefix(), etcdc.WithSort(etcdc.SortByCreateRevision, etcdc.SortDescend), etcdc.WithLimit(1))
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

func CreateUpload(ctx context.Context, etcd *etcdc.Client, teamID, siteID uint64, u *Upload) error {
	b, err := encoding.Mode.Marshal(u)
	if err != nil {
		return fmt.Errorf("cbor marshal failed: %v", err)
	}
	dom := Domain{
		Name:   fmt.Sprintf("%d.%d.%s", u.ID, siteID, shared.OurDomain),
		TeamID: teamID,
		SiteID: siteID,
		Bundle: &(u.Bundle),
	}
	db, err := encoding.Mode.Marshal(dom)
	if err != nil {
		return fmt.Errorf("cbor marshal failed: %v", err)
	}
	txn, err := etcd.Txn(ctx).If().
		Then(etcdc.OpPut(fmt.Sprintf("/s/%d/u/%d", siteID, u.ID), string(b)),
			etcdc.OpPut(fmt.Sprintf("/d/%s", dom.Name), string(db))).
		Commit()
	if !txn.Succeeded {
		return fmt.Errorf("etcd txn failed: %v", err)
	}
	if err != nil {
		return fmt.Errorf("etcd write failed: %v", err)
	}
	return nil
}

func CreateLaunch(ctx context.Context, etcd *etcdc.Client, id uint64, l *Launch) error {
	b, err := encoding.Mode.Marshal(l)
	if err != nil {
		return fmt.Errorf("cbor marshal failed: %v", err)
	}
	_, err = etcd.Put(ctx, fmt.Sprintf("/s/%d/l/%d", id, l.ID), string(b))
	if err != nil {
		return fmt.Errorf("etcd write failed: %v", err)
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

func UpsertSession(ctx context.Context, etcd *etcdc.Client, sessionID []byte, session *Session) error {
	b, err := encoding.Mode.Marshal(session)
	if err != nil {
		return fmt.Errorf("cbor marshal failed: %v", err)
	}
	_, err = etcd.Put(ctx, fmt.Sprintf("/S/%s", base64.RawURLEncoding.EncodeToString(sessionID)), string(b))
	if err != nil {
		return fmt.Errorf("etcd write failed: %v", err)
	}
	return nil
}

func DeleteSession(ctx context.Context, etcd *etcdc.Client, sessionID []byte) error {
	_, err := etcd.Delete(ctx, fmt.Sprintf("/S/%s", base64.RawURLEncoding.EncodeToString(sessionID)))
	if err != nil {
		return fmt.Errorf("etcd delete failed: %v", err)
	}
	return nil
}

func InsertEnrollment(ctx context.Context, etcd *etcdc.Client, userID uint64, sessionID []byte, enrollment Enrollment) error {
	userKey := fmt.Sprintf("/u/%d", userID)
	enrollmentKey := fmt.Sprintf("/e/%s", enrollment.ID)
	for {
		existingEnrollment, err := GetAuthenticatedEnrollment(ctx, etcd, enrollment.ID)
		if err != nil {
			return fmt.Errorf("get existing enrollment failed: %v", err)
		}
		if existingEnrollment != nil {
			return fmt.Errorf("enrollment %s already exists", enrollment.ID)
		}
		user, userModID, err := GetUser(ctx, etcd, userID)
		if err != nil {
			return err
		}
		if user == nil {
			return fmt.Errorf("user %d not found", userID)
		}
		if user.WebKeys == nil {
			user.WebKeys = make(map[string]CredInfo)
		}
		user.WebKeys[enrollment.ID] = CredInfo{
			CreatedAt:         time.Now(),
			CreatingSessionID: sessionID,
		}
		ub, err := encoding.Mode.Marshal(user)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}
		cred := AuthenticatedEnrollment{
			UserID:     userID,
			Enrollment: enrollment,
		}
		eb, err := encoding.Mode.Marshal(cred)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}
		txnr, err := etcd.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(userKey), "=", userModID),
				etcdc.Compare(etcdc.ModRevision(enrollmentKey), "=", 0)).
			Then(
				etcdc.OpPut(userKey, string(ub)),
				etcdc.OpPut(enrollmentKey, string(eb)),
			).
			Commit()
		if err != nil {
			return fmt.Errorf("etcd write failed: %v", err)
		}
		if txnr.Succeeded {
			break
		}
	}
	return nil
}

func StartTeam(ctx context.Context, e *etcdc.Client, userID uint64) error {
	teamID, err := etcd.IncAndGet(ctx, e, "/C/t")
	if err != nil {
		return fmt.Errorf("could not allocate team: %v", err)
	}
	for {
		u, um, err := GetUser(ctx, e, userID)
		if err != nil {
			return fmt.Errorf("get user failed: %v", err)
		}
		if u == nil {
			return fmt.Errorf("user %d not found", userID)
		}
		if u.Teams == nil {
			u.Teams = make(map[uint64]struct{})
		}
		u.Teams[teamID] = struct{}{}
		ub, err := encoding.Mode.Marshal(u)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}
		team := Team{
			ID: teamID,
			Users: map[uint64]struct{}{
				userID: {},
			},
		}
		tb, err := encoding.Mode.Marshal(team)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}
		txnr, err := e.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(fmt.Sprintf("/u/%d", userID)), "=", um),
				etcdc.Compare(etcdc.ModRevision(fmt.Sprintf("/t/%d", teamID)), "=", 0)).
			Then(
				etcdc.OpPut(fmt.Sprintf("/u/%d", userID), string(ub)),
				etcdc.OpPut(fmt.Sprintf("/t/%d", teamID), string(tb)),
			).
			Commit()
		if err != nil {
			return fmt.Errorf("etcd write failed: %v", err)
		}
		if txnr.Succeeded {
			break
		}
	}
	return nil
}

func DeleteAPIKey(ctx context.Context, e *etcdc.Client, userID uint64, keyID protocol.Hash) error {
	lookup, err := LookupAPIKeyByHash(ctx, e, keyID)
	if err != nil {
		return fmt.Errorf("lookup failed: %v", err)
	}
	if lookup == nil {
		return fmt.Errorf("key not found")
	}
	if lookup.Type == OwnedByUser {
		if lookup.Owner != userID {
			return fmt.Errorf("key not owned by user")
		}
		for {
			u, um, err := GetUser(ctx, e, userID)
			if err != nil {
				return fmt.Errorf("get user failed: %v", err)
			}
			if u == nil {
				return fmt.Errorf("user not found")
			}
			if _, ok := u.APIKeys[keyID]; !ok {
				return fmt.Errorf("key not found in user")
			}
			delete(u.APIKeys, keyID)
			ub, err := encoding.Mode.Marshal(u)
			if err != nil {
				return fmt.Errorf("cbor marshal failed: %v", err)
			}
			txnr, err := e.Txn(ctx).
				If(etcdc.Compare(etcdc.ModRevision(fmt.Sprintf("/u/%d", userID)), "=", um)).
				Then(etcdc.OpPut(fmt.Sprintf("/u/%d", userID), string(ub)),
					etcdc.OpDelete(fmt.Sprintf("/a/%s", keyID))).
				Commit()
			if err != nil {
				return fmt.Errorf("etcd write failed: %v", err)
			}
			if txnr.Succeeded {
				break
			}
		}
	} else {
		for {
			team, tm, err := GetTeam(ctx, e, lookup.Owner)
			if err != nil {
				return fmt.Errorf("get team failed: %v", err)
			}
			if team == nil {
				return fmt.Errorf("team not found")
			}
			if team.Users == nil {
				return fmt.Errorf("team has no users")
			}
			if _, ok := team.Users[userID]; !ok {
				return fmt.Errorf("user not in team")
			}
			if _, ok := team.APIKeys[keyID]; !ok {
				return fmt.Errorf("key not found in team")
			}
			delete(team.APIKeys, keyID)
			tb, err := encoding.Mode.Marshal(team)
			if err != nil {
				return fmt.Errorf("cbor marshal failed: %v", err)
			}
			txnr, err := e.Txn(ctx).
				If(etcdc.Compare(etcdc.ModRevision(fmt.Sprintf("/t/%d", lookup.Owner)), "=", tm)).
				Then(etcdc.OpPut(fmt.Sprintf("/t/%d", lookup.Owner), string(tb)),
					etcdc.OpDelete(fmt.Sprintf("/a/%s", keyID))).
				Commit()
			if err != nil {
				return fmt.Errorf("etcd write failed: %v", err)
			}
			if txnr.Succeeded {
				break
			}
		}
	}
	return nil
}

func DeleteWebPasskey(ctx context.Context, e *etcdc.Client, userID uint64, keyID string) error {
	userKey := fmt.Sprintf("/u/%d", userID)
	enrollmentKey := fmt.Sprintf("/e/%s", keyID)
	for {
		u, um, err := GetUser(ctx, e, userID)
		if err != nil {
			return fmt.Errorf("get user failed: %v", err)
		}
		if u == nil {
			return fmt.Errorf("user %d not found", userID)
		}
		if u.WebKeys == nil {
			return fmt.Errorf("user %d has no web keys", userID)
		}
		if _, ok := u.WebKeys[keyID]; !ok {
			return fmt.Errorf("key %s not found", keyID)
		}
		delete(u.WebKeys, keyID)
		ub, err := encoding.Mode.Marshal(u)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}
		txnr, err := e.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(userKey), "=", um)).
			Then(
				etcdc.OpPut(userKey, string(ub)),
				etcdc.OpDelete(enrollmentKey),
			).
			Commit()
		if err != nil {
			return fmt.Errorf("etcd write failed: %v", err)
		}
		if txnr.Succeeded {
			break
		}
	}
	return nil
}

func UpdateAPIKey(ctx context.Context, e *etcdc.Client, userID uint64, keyID protocol.Hash, update NameOnlyUpdate) error {
	lookup, err := LookupAPIKeyByHash(ctx, e, keyID)
	if err != nil {
		return fmt.Errorf("lookup failed: %v", err)
	}
	if lookup == nil {
		return fmt.Errorf("key not found")
	}
	if lookup.Type == OwnedByUser {
		if lookup.Owner != userID {
			return fmt.Errorf("key not owned by user")
		}
		for {
			u, um, err := GetUser(ctx, e, userID)
			if err != nil {
				return fmt.Errorf("get user failed: %v", err)
			}
			if u == nil {
				return fmt.Errorf("user not found")
			}
			if u.APIKeys == nil {
				return fmt.Errorf("user has no API keys")
			}
			var k CredInfo
			var ok bool
			if k, ok = u.APIKeys[keyID]; !ok {
				return fmt.Errorf("key not found in user")
			}
			if update.Name != nil {
				k.Name = *update.Name
			}
			u.APIKeys[keyID] = k
			ub, err := encoding.Mode.Marshal(u)
			if err != nil {
				return fmt.Errorf("cbor marshal failed: %v", err)
			}
			txnr, err := e.Txn(ctx).
				If(etcdc.Compare(etcdc.ModRevision(fmt.Sprintf("/u/%d", userID)), "=", um)).
				Then(etcdc.OpPut(fmt.Sprintf("/u/%d", userID), string(ub))).
				Commit()
			if err != nil {
				return fmt.Errorf("etcd write failed: %v", err)
			}
			if txnr.Succeeded {
				break
			}
		}
	} else {
		for {
			t, tm, err := GetTeam(ctx, e, lookup.Owner)
			if err != nil {
				return fmt.Errorf("get team failed: %v", err)
			}
			if t == nil {
				return fmt.Errorf("team not found")
			}
			if t.Users == nil {
				return fmt.Errorf("team has no users")
			}
			if _, ok := t.Users[userID]; !ok {
				return fmt.Errorf("user not in team")
			}
			if t.APIKeys == nil {
				return fmt.Errorf("team has no API keys")
			}
			var k CredInfo
			var ok bool
			if k, ok = t.APIKeys[keyID]; !ok {
				return fmt.Errorf("key not found in team")
			}
			if update.Name != nil {
				k.Name = *update.Name
			}
			t.APIKeys[keyID] = k
			tb, err := encoding.Mode.Marshal(t)
			if err != nil {
				return fmt.Errorf("cbor marshal failed: %v", err)
			}
			txnr, err := e.Txn(ctx).
				If(etcdc.Compare(etcdc.ModRevision(fmt.Sprintf("/t/%d", lookup.Owner)), "=", tm)).
				Then(etcdc.OpPut(fmt.Sprintf("/t/%d", lookup.Owner), string(tb))).
				Commit()
			if err != nil {
				return fmt.Errorf("etcd write failed: %v", err)
			}
			if txnr.Succeeded {
				break
			}
		}
	}
	return nil
}

func UpdateWebPasskey(ctx context.Context, e *etcdc.Client, userID uint64, id string, update NameOnlyUpdate) error {
	userKey := fmt.Sprintf("/u/%d", userID)
	for {
		u, um, err := GetUser(ctx, e, userID)
		if err != nil {
			return fmt.Errorf("get user failed: %v", err)
		}
		if u == nil {
			return fmt.Errorf("user %d not found", userID)
		}
		if u.WebKeys == nil {
			return fmt.Errorf("user %d has no web keys", userID)
		}
		var k CredInfo
		var ok bool
		if k, ok = u.WebKeys[id]; !ok {
			return fmt.Errorf("key %s not found", id)
		}
		if update.Name != nil {
			k.Name = *update.Name
		}
		u.WebKeys[id] = k
		ub, err := encoding.Mode.Marshal(u)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}
		txnr, err := e.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(userKey), "=", um)).
			Then(etcdc.OpPut(userKey, string(ub))).
			Commit()
		if err != nil {
			return fmt.Errorf("etcd write failed: %v", err)
		}
		if txnr.Succeeded {
			break
		}
	}
	return nil
}

func InsertUserAPIKey(ctx context.Context, e *etcdc.Client, sessionID []byte, userID uint64) error {
	rnd := make([]byte, 16)
	if _, err := rand.Read(rnd); err != nil {
		return fmt.Errorf("key generation failed: %v", err)
	}
	key := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(rnd)
	hash := protocol.Hash(blake3.Sum256(([]byte)(key)))
	lookup := APIKeyLookup{
		Type:  OwnedByUser,
		Owner: userID,
	}
	lb, err := encoding.Mode.Marshal(lookup)
	if err != nil {
		return fmt.Errorf("cbor marshal failed: %v", err)
	}
	for {
		user, um, err := GetUser(ctx, e, userID)
		if err != nil {
			return fmt.Errorf("get user failed: %v", err)
		}
		if user == nil {
			return fmt.Errorf("user %d not found", userID)
		}
		if user.APIKeys == nil {
			user.APIKeys = make(map[protocol.Hash]CredInfo)
		}
		user.APIKeys[hash] = CredInfo{
			CreatedAt:         time.Now(),
			CreatingUserID:    userID,
			CreatingSessionID: sessionID,
		}
		ub, err := encoding.Mode.Marshal(user)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}
		session, sm, err := GetSession(ctx, e, sessionID)
		if err != nil {
			return fmt.Errorf("get session failed: %v", err)
		}
		if session == nil {
			return fmt.Errorf("session not found")
		}
		if session.CreatedAPIKeys == nil {
			session.CreatedAPIKeys = make(map[protocol.Hash]string)
		}
		session.CreatedAPIKeys[hash] = key
		sb, err := encoding.Mode.Marshal(session)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}

		userKey := fmt.Sprintf("/u/%d", userID)
		sessionKey := fmt.Sprintf("/S/%s", base64.RawURLEncoding.EncodeToString(sessionID))

		txnr, err := e.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(userKey), "=", um),
				etcdc.Compare(etcdc.ModRevision(sessionKey), "=", sm)).
			Then(
				etcdc.OpPut(userKey, string(ub)),
				etcdc.OpPut(sessionKey, string(sb)),
				etcdc.OpPut(fmt.Sprintf("/a/%s", base64.RawURLEncoding.EncodeToString(hash[:])), string(lb)),
			).
			Commit()
		if err != nil {
			return fmt.Errorf("etcd write failed: %v", err)
		}
		if txnr.Succeeded {
			break
		}
	}
	return nil
}

func InsertTeamAPIKey(ctx context.Context, e *etcdc.Client, sessionID []byte, userID uint64, teamID uint64) error {
	rnd := make([]byte, 16)
	if _, err := rand.Read(rnd); err != nil {
		return fmt.Errorf("key generation failed: %v", err)
	}
	key := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(rnd)
	hash := protocol.Hash(blake3.Sum256(([]byte)(key)))
	lookup := APIKeyLookup{
		Type:  OwnedByTeam,
		Owner: teamID,
	}
	lb, err := encoding.Mode.Marshal(lookup)
	if err != nil {
		return fmt.Errorf("cbor marshal failed: %v", err)
	}
	for {
		team, tm, err := GetTeam(ctx, e, teamID)
		if err != nil {
			return fmt.Errorf("get team failed: %v", err)
		}
		if team == nil {
			return fmt.Errorf("team %d not found", userID)
		}
		if team.Users == nil {
			return fmt.Errorf("team has no users")
		}
		if _, ok := team.Users[userID]; !ok {
			return fmt.Errorf("user not in team")
		}
		if team.APIKeys == nil {
			team.APIKeys = make(map[protocol.Hash]CredInfo)
		}
		team.APIKeys[hash] = CredInfo{
			CreatedAt:         time.Now(),
			CreatingUserID:    userID,
			CreatingSessionID: sessionID,
		}
		tb, err := encoding.Mode.Marshal(team)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}
		session, sm, err := GetSession(ctx, e, sessionID)
		if err != nil {
			return fmt.Errorf("get session failed: %v", err)
		}
		if session == nil {
			return fmt.Errorf("session not found")
		}
		if session.CreatedAPIKeys == nil {
			session.CreatedAPIKeys = make(map[protocol.Hash]string)
		}
		session.CreatedAPIKeys[hash] = key
		sb, err := encoding.Mode.Marshal(session)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}

		teamKey := fmt.Sprintf("/t/%d", teamID)
		sessionKey := fmt.Sprintf("/S/%s", base64.RawURLEncoding.EncodeToString(sessionID))

		txnr, err := e.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(teamKey), "=", tm),
				etcdc.Compare(etcdc.ModRevision(sessionKey), "=", sm)).
			Then(
				etcdc.OpPut(teamKey, string(tb)),
				etcdc.OpPut(sessionKey, string(sb)),
				etcdc.OpPut(fmt.Sprintf("/a/%s", base64.RawURLEncoding.EncodeToString(hash[:])), string(lb)),
			).
			Commit()
		if err != nil {
			return fmt.Errorf("etcd write failed: %v", err)
		}
		if txnr.Succeeded {
			break
		}
	}
	return nil
}

func RemoveMember(ctx context.Context, e *etcdc.Client, userID uint64, teamID uint64, removedUserID uint64) error {
	for {
		team, tm, err := GetTeam(ctx, e, teamID)
		if err != nil {
			return fmt.Errorf("get team failed: %v", err)
		}
		if team == nil {
			return fmt.Errorf("team not found")
		}
		if team.Users == nil {
			return fmt.Errorf("team has no users")
		}
		if _, ok := team.Users[userID]; !ok {
			return fmt.Errorf("user not in team")
		}
		if _, ok := team.Users[removedUserID]; !ok {
			return fmt.Errorf("user not in team")
		}
		delete(team.Users, removedUserID)
		if len(team.Users) == 0 {
			return fmt.Errorf("team cannot be empty")
		}
		tb, err := encoding.Mode.Marshal(team)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}

		removedUser, um, err := GetUser(ctx, e, removedUserID)
		if err != nil {
			return fmt.Errorf("get user failed: %v", err)
		}
		if removedUser == nil {
			return fmt.Errorf("removed user not found")
		}
		if removedUser.Teams == nil {
			return fmt.Errorf("removed user has no teams")
		}
		if _, ok := removedUser.Teams[teamID]; !ok {
			return fmt.Errorf("removed user not in team")
		}
		delete(removedUser.Teams, teamID)
		ub, err := encoding.Mode.Marshal(removedUser)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}
		teamKey := fmt.Sprintf("/t/%d", teamID)
		userKey := fmt.Sprintf("/u/%d", removedUserID)
		txnr, err := e.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(teamKey), "=", tm),
				etcdc.Compare(etcdc.ModRevision(userKey), "=", um)).
			Then(etcdc.OpPut(teamKey, string(tb)),
				etcdc.OpPut(userKey, string(ub))).
			Commit()
		if err != nil {
			return fmt.Errorf("etcd write failed: %v", err)
		}
		if txnr.Succeeded {
			break
		}
	}
	return nil
}

func InsertTeamInvite(ctx context.Context, e *etcdc.Client, userID uint64, teamID uint64) error {
	for {
		team, tm, err := GetTeam(ctx, e, teamID)
		if err != nil {
			return fmt.Errorf("get team failed: %v", err)
		}
		if team == nil {
			return fmt.Errorf("team not found")
		}
		if team.Users == nil {
			return fmt.Errorf("team has no users")
		}
		if _, ok := team.Users[userID]; !ok {
			return fmt.Errorf("user not in team")
		}

		rnd := make([]byte, 16)
		if _, err := rand.Read(rnd); err != nil {
			return fmt.Errorf("invite code generation failed: %v", err)
		}
		code := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(rnd)

		if team.Invites == nil {
			team.Invites = make(map[string]struct{})
		}
		team.Invites[code] = struct{}{}

		tb, err := encoding.Mode.Marshal(team)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}

		invite := Invite{
			ID:             code,
			TeamID:         teamID,
			CreatedAt:      time.Now(),
			CreatingUserID: userID,
		}
		ib, err := encoding.Mode.Marshal(invite)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}

		teamKey := fmt.Sprintf("/t/%d", teamID)
		txnr, err := e.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(teamKey), "=", tm)).
			Then(etcdc.OpPut(teamKey, string(tb)), etcdc.OpPut(fmt.Sprintf("/i/%s", code), string(ib))).
			Commit()
		if err != nil {
			return fmt.Errorf("etcd write failed: %v", err)
		}
		if txnr.Succeeded {
			break
		}
	}
	return nil
}

func AcceptInvite(ctx context.Context, e *etcdc.Client, userID uint64, inviteID string) error {
	invite, err := GetInvite(ctx, e, inviteID)
	if err != nil {
		return fmt.Errorf("get invite failed: %v", err)
	}
	if invite == nil {
		return fmt.Errorf("invite not found")
	}
	for {
		team, tm, err := GetTeam(ctx, e, invite.TeamID)
		if err != nil {
			return fmt.Errorf("get team failed: %v", err)
		}
		if team == nil {
			return fmt.Errorf("team not found")
		}
		delete(team.Invites, inviteID)
		if team.Users == nil {
			team.Users = make(map[uint64]struct{})
		}
		team.Users[userID] = struct{}{}
		tb, err := encoding.Mode.Marshal(team)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}

		user, um, err := GetUser(ctx, e, userID)
		if err != nil {
			return fmt.Errorf("get user failed: %v", err)
		}
		if user == nil {
			return fmt.Errorf("user not found")
		}
		if user.Teams == nil {
			user.Teams = make(map[uint64]struct{})
		}
		user.Teams[invite.TeamID] = struct{}{}
		ub, err := encoding.Mode.Marshal(user)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}

		teamKey := fmt.Sprintf("/t/%d", invite.TeamID)
		userKey := fmt.Sprintf("/u/%d", userID)
		txnr, err := e.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(teamKey), "=", tm),
				etcdc.Compare(etcdc.ModRevision(userKey), "=", um)).
			Then(etcdc.OpPut(teamKey, string(tb)),
				etcdc.OpPut(userKey, string(ub)),
				etcdc.OpDelete(fmt.Sprintf("/i/%s", inviteID))).
			Commit()
		if err != nil {
			return fmt.Errorf("etcd write failed: %v", err)
		}
		if txnr.Succeeded {
			break
		}
	}
	return nil
}

func DeleteTeam(ctx context.Context, e *etcdc.Client, userID uint64, teamID uint64) error {
	for {
		team, tm, err := GetTeam(ctx, e, teamID)
		if err != nil {
			return fmt.Errorf("get team failed: %v", err)
		}
		if team == nil {
			return fmt.Errorf("team not found")
		}
		if team.Users == nil {
			return fmt.Errorf("team has no users")
		}
		if _, ok := team.Users[userID]; !ok {
			return fmt.Errorf("user not in team")
		}

		if team.Sites != nil && len(team.Sites) > 0 {
			return fmt.Errorf("team still has sites")
		}

		ifs := []etcdc.Cmp{
			etcdc.Compare(etcdc.ModRevision(fmt.Sprintf("/t/%d", teamID)), "=", tm),
		}
		thens := []etcdc.Op{
			etcdc.OpDelete(fmt.Sprintf("/t/%d", teamID)),
		}

		for tid := range team.Invites {
			thens = append(thens, etcdc.OpDelete(fmt.Sprintf("/i/%s", tid)))
		}

		for aid := range team.APIKeys {
			thens = append(thens, etcdc.OpDelete(fmt.Sprintf("/a/%s", base64.RawURLEncoding.EncodeToString(aid[:]))))
		}

		for uid := range team.Users {
			user, um, err := GetUser(ctx, e, uid)
			if err != nil {
				return fmt.Errorf("get user failed: %v", err)
			}
			if user == nil {
				return fmt.Errorf("user not found")
			}
			if user.Teams == nil {
				return fmt.Errorf("user has no teams")
			}
			delete(user.Teams, teamID)
			ub, err := encoding.Mode.Marshal(user)
			if err != nil {
				return fmt.Errorf("cbor marshal failed: %v", err)
			}
			k := fmt.Sprintf("/u/%d", uid)
			ifs = append(ifs, etcdc.Compare(etcdc.ModRevision(k), "=", um))
			thens = append(thens, etcdc.OpPut(k, string(ub)))
		}

		txnr, err := e.Txn(ctx).If(ifs...).Then(thens...).Commit()
		if err != nil {
			return fmt.Errorf("etcd write failed: %v", err)
		}
		if txnr.Succeeded {
			break
		}
	}
	return nil
}

func UpdateTeam(ctx context.Context, e *etcdc.Client, userID uint64, teamID uint64, update NameOnlyUpdate) error {
	for {
		team, tm, err := GetTeam(ctx, e, teamID)
		if err != nil {
			return fmt.Errorf("get team failed: %v", err)
		}
		if team == nil {
			return fmt.Errorf("team not found")
		}
		if team.Users == nil {
			return fmt.Errorf("team has no users")
		}
		if _, ok := team.Users[userID]; !ok {
			return fmt.Errorf("user not in team")
		}
		if update.Name != nil {
			team.Name = *update.Name
		}
		tb, err := encoding.Mode.Marshal(team)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}
		teamKey := fmt.Sprintf("/t/%d", teamID)
		txnr, err := e.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(teamKey), "=", tm)).
			Then(etcdc.OpPut(teamKey, string(tb))).
			Commit()
		if err != nil {
			return fmt.Errorf("etcd write failed: %v", err)
		}
		if txnr.Succeeded {
			break
		}
	}
	return nil
}
