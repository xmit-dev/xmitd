package model

import (
	"context"
	"fmt"
	"github.com/fxamacker/cbor/v2"
	"github.com/xmit-co/xmit/protocol"
	"github.com/xmit-co/xmitd/encoding"
	"github.com/zeebo/blake3"
	etcdc "go.etcd.io/etcd/client/v3"
	"time"
)

const (
	LaunchLookbackCount   = 5
	LaunchFallthroughTime = -10 * time.Minute
)

// ACME challenge is stored at /A/key -> token

// Legos are stored at /R/{host}
type Legos struct {
	Key []byte
}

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

// CertStatus tracks certificate issuance failures
type CertStatus struct {
	Failures int       `cbor:"1,keyasint,omitempty"`
	LastFail time.Time `cbor:"2,keyasint,omitempty"`
	LastErr  string    `cbor:"3,keyasint,omitempty"`
	Paused   bool      `cbor:"4,keyasint,omitempty"`
}

// Domain is stored at /d/{Name}
type Domain struct {
	Name   string `cbor:"1,keyasint,omitempty"`
	SiteID uint64 `cbor:"3,keyasint,omitempty"`
	// Only set for x.x.xmit.co domains
	Bundle *protocol.Hash `cbor:"4,keyasint,omitempty"`
	// Certificate issuance status
	Cert *CertStatus `cbor:"5,keyasint,omitempty"`
	// Path of the found.as page this domain serves; SiteID is 0 when set
	Found string `cbor:"6,keyasint,omitempty"`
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
	Secret   string    `cbor:"6,keyasint,omitempty"`
}

// ActiveBundle describes a bundle currently considered active along with the most recent launch time.
type ActiveBundle struct {
	Bundle     protocol.Hash
	LaunchedAt time.Time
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

// AnalyticsView stores saved analytics query settings
type AnalyticsView struct {
	Name        string   `cbor:"1,keyasint,omitempty"`
	Range       string   `cbor:"2,keyasint,omitempty"` // "1d", "7d", "30d", "custom", etc.
	Granularity string   `cbor:"3,keyasint,omitempty"` // "none", "hour", "day", "month"
	GroupBy     []string `cbor:"4,keyasint,omitempty"`
	Filters     string   `cbor:"5,keyasint,omitempty"` // JSON-encoded filters
	Limit       uint64   `cbor:"6,keyasint,omitempty"`
	Stacked     bool     `cbor:"7,keyasint,omitempty"`
	SortByCount bool     `cbor:"8,keyasint,omitempty"`
	SiteIDs     []uint64 `cbor:"9,keyasint,omitempty"`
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

// UserSettings is stored at /U/{ID} (parallel to User record)
type UserSettings struct {
	AnalyticsViews map[string]AnalyticsView `cbor:"1,keyasint,omitempty"`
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
	IsSupport      bool                     `cbor:"4,keyasint,omitempty"` // Cached support team membership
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

// IndieAuthCode is a single-use IndieAuth authorization code, stored at
// /IA/{code} with a short lease. It is minted after a found.as page owner or an
// xmit site owner approves a sign-in and consumed once by the client's code
// exchange.
type IndieAuthCode struct {
	Me            string `cbor:"1,keyasint,omitempty"`
	ClientID      string `cbor:"2,keyasint,omitempty"`
	RedirectURI   string `cbor:"3,keyasint,omitempty"`
	CodeChallenge string `cbor:"4,keyasint,omitempty"`
	Method        string `cbor:"5,keyasint,omitempty"`
	Scope         string `cbor:"6,keyasint,omitempty"`
	// Path is the found.as page path, kept so the profile scope can load the
	// published profile without re-resolving Me.
	Path string `cbor:"7,keyasint,omitempty"`
	// SiteID is the xmit site backing Me for codes minted by the xmit.co
	// issuer, so tokens issued from them can be indexed under their site.
	SiteID uint64 `cbor:"8,keyasint,omitempty"`
}

// IndieAuthToken is a scoped IndieAuth access token, stored at /IAT/{hash of the
// token} so the raw token never touches storage. Issued by the token endpoint
// and looked up by resource servers verifying a Bearer token.
type IndieAuthToken struct {
	Me        string    `cbor:"1,keyasint,omitempty"`
	ClientID  string    `cbor:"2,keyasint,omitempty"`
	Scope     string    `cbor:"3,keyasint,omitempty"`
	CreatedAt time.Time `cbor:"4,keyasint,omitempty"`
	ExpiresAt time.Time `cbor:"5,keyasint,omitempty"`
}

// SiteIndieAuthTokens indexes the live IndieAuth access tokens issued for an
// xmit site, stored at /IAS/{siteID} and keyed by token hash. Tokens at
// /IAT/{hash} expire through their lease; index entries are pruned lazily by
// ExpiresAt, so readers must filter expired entries.
type SiteIndieAuthTokens struct {
	Tokens map[string]IndieAuthToken `cbor:"1,keyasint,omitempty"`
}

// KeyRequest is stored at /r/{UUID}
type KeyRequest struct {
	ID         string        `cbor:"1,keyasint,omitempty"`
	CreatedAt  time.Time     `cbor:"2,keyasint,omitempty"`
	Key        string        `cbor:"3,keyasint,omitempty"` // Set when approved
	Name       string        `cbor:"4,keyasint,omitempty"` // Name for the API key
	SecretHash protocol.Hash `cbor:"5,keyasint,omitempty"` // Hash of the secret held by requester
}

// TicketStatus represents the state of a support ticket
type TicketStatus uint8

const (
	TicketStatusAwaitingCustomer TicketStatus = iota
	TicketStatusAwaitingSupport
	TicketStatusClosed
)

// Ticket is stored at /T/{ID}
// Message refs are stored at /T/{ID}/m/{messageID} -> TicketMessageRef
// Message content is stored in S3 at m/{hash} (content-addressable)
type Ticket struct {
	ID           uint64       `cbor:"1,keyasint,omitempty"`
	TeamID       uint64       `cbor:"2,keyasint,omitempty"`
	Title        string       `cbor:"3,keyasint,omitempty"`
	CreatedAt    time.Time    `cbor:"4,keyasint,omitempty"`
	UpdatedAt    time.Time    `cbor:"5,keyasint,omitempty"`
	Status       TicketStatus `cbor:"6,keyasint,omitempty"`
	MessageCount uint64       `cbor:"7,keyasint,omitempty"`
	CreatedBy    uint64       `cbor:"8,keyasint,omitempty"` // User who created the ticket
}

// TicketMessageRef is stored at /T/{ticketID}/m/{messageID}
// Points to content-addressable message in S3
type TicketMessageRef struct {
	ID          uint64        `cbor:"1,keyasint,omitempty"`
	TicketID    uint64        `cbor:"2,keyasint,omitempty"`
	UserID      uint64        `cbor:"3,keyasint,omitempty"`
	IsAdmin     bool          `cbor:"4,keyasint,omitempty"`
	ContentHash protocol.Hash `cbor:"5,keyasint,omitempty"` // Hash of content in S3
	CreatedAt   time.Time     `cbor:"6,keyasint,omitempty"`
}

// TicketMessage is the full message including content (for API responses)
type TicketMessage struct {
	ID        uint64    `cbor:"1,keyasint,omitempty"`
	TicketID  uint64    `cbor:"2,keyasint,omitempty"`
	UserID    uint64    `cbor:"3,keyasint,omitempty"`
	IsAdmin   bool      `cbor:"4,keyasint,omitempty"`
	Content   string    `cbor:"5,keyasint,omitempty"`
	CreatedAt time.Time `cbor:"6,keyasint,omitempty"`
}

// TeamTickets tracks which tickets belong to a team, stored at /T/t/{teamID}
type TeamTickets struct {
	Tickets map[uint64]struct{} `cbor:"1,keyasint,omitempty"`
}

// OpenTickets tracks all non-closed tickets, stored at /T/open
type OpenTickets struct {
	Tickets map[uint64]struct{} `cbor:"1,keyasint,omitempty"`
}

func GetAndDeleteChallenge(ctx context.Context, etcd *etcdc.Client, challenge string) (*Challenge, error) {
	k := ChallengeKey(challenge)
	kvs, err := etcd.Get(ctx, k, etcdc.WithSerializable())
	if err != nil {
		return nil, fmt.Errorf("etcd read failed: %v", err)
	}
	if len(kvs.Kvs) == 0 {
		return nil, nil
	}
	txnResp, err := etcd.Txn(ctx).If(
		etcdc.Compare(etcdc.ModRevision(k), "=", kvs.Kvs[0].ModRevision),
	).Then(
		etcdc.OpDelete(k),
	).Commit()
	if err != nil {
		return nil, fmt.Errorf("etcd delete failed: %v", err)
	}
	if !txnResp.Succeeded {
		return nil, nil
	}
	var c Challenge
	if err := cbor.Unmarshal(kvs.Kvs[0].Value, &c); err != nil {
		return nil, fmt.Errorf("cbor unmarshal failed: %v", err)
	}
	return &c, nil
}

// PutIndieAuthCode stores an IndieAuth authorization code with a short lease.
func PutIndieAuthCode(ctx context.Context, etcd *etcdc.Client, code string, c *IndieAuthCode) error {
	b, err := encoding.Mode.Marshal(c)
	if err != nil {
		return fmt.Errorf("cbor marshal failed: %v", err)
	}
	r, err := etcd.Lease.Grant(ctx, 600)
	if err != nil {
		return fmt.Errorf("etcd lease failed: %v", err)
	}
	if _, err = etcd.Put(ctx, IndieAuthCodeKey(code), string(b), etcdc.WithLease(r.ID)); err != nil {
		return fmt.Errorf("etcd write failed: %v", err)
	}
	return nil
}

// GetAndDeleteIndieAuthCode atomically fetches and removes a code, so it can be
// redeemed at most once. Returns nil (no error) if the code is absent or expired.
func GetAndDeleteIndieAuthCode(ctx context.Context, etcd *etcdc.Client, code string) (*IndieAuthCode, error) {
	k := IndieAuthCodeKey(code)
	kvs, err := etcd.Get(ctx, k, etcdc.WithSerializable())
	if err != nil {
		return nil, fmt.Errorf("etcd read failed: %v", err)
	}
	if len(kvs.Kvs) == 0 {
		return nil, nil
	}
	txnResp, err := etcd.Txn(ctx).If(
		etcdc.Compare(etcdc.ModRevision(k), "=", kvs.Kvs[0].ModRevision),
	).Then(
		etcdc.OpDelete(k),
	).Commit()
	if err != nil {
		return nil, fmt.Errorf("etcd delete failed: %v", err)
	}
	if !txnResp.Succeeded {
		return nil, nil
	}
	var c IndieAuthCode
	if err := cbor.Unmarshal(kvs.Kvs[0].Value, &c); err != nil {
		return nil, fmt.Errorf("cbor unmarshal failed: %v", err)
	}
	return &c, nil
}

// PutIndieAuthToken stores an access token (keyed by hash) with a lease of
// ttlSeconds, after which the token expires.
func PutIndieAuthToken(ctx context.Context, etcd *etcdc.Client, hash string, t *IndieAuthToken, ttlSeconds int64) error {
	b, err := encoding.Mode.Marshal(t)
	if err != nil {
		return fmt.Errorf("cbor marshal failed: %v", err)
	}
	r, err := etcd.Lease.Grant(ctx, ttlSeconds)
	if err != nil {
		return fmt.Errorf("etcd lease failed: %v", err)
	}
	if _, err = etcd.Put(ctx, IndieAuthTokenKey(hash), string(b), etcdc.WithLease(r.ID)); err != nil {
		return fmt.Errorf("etcd write failed: %v", err)
	}
	return nil
}

// GetSiteIndieAuthTokens returns a site's IndieAuth token index and its mod
// revision (0 when absent). Entries may have expired; filter by ExpiresAt.
func GetSiteIndieAuthTokens(ctx context.Context, etcd *etcdc.Client, siteID uint64) (*SiteIndieAuthTokens, int64, error) {
	kvs, err := etcd.Get(ctx, SiteIndieAuthTokensKey(siteID), etcdc.WithSerializable())
	if err != nil {
		return nil, 0, fmt.Errorf("etcd read failed: %v", err)
	}
	if len(kvs.Kvs) == 0 {
		return nil, 0, nil
	}
	var t SiteIndieAuthTokens
	if err := cbor.Unmarshal(kvs.Kvs[0].Value, &t); err != nil {
		return nil, 0, fmt.Errorf("cbor unmarshal failed: %v", err)
	}
	return &t, kvs.Kvs[0].ModRevision, nil
}

// IndexSiteIndieAuthToken records an issued token in its site's index, pruning
// entries that have expired in the meantime.
func IndexSiteIndieAuthToken(ctx context.Context, etcd *etcdc.Client, siteID uint64, hash string, t *IndieAuthToken) error {
	key := SiteIndieAuthTokensKey(siteID)
	for {
		idx, modRev, err := GetSiteIndieAuthTokens(ctx, etcd, siteID)
		if err != nil {
			return err
		}
		if idx == nil {
			idx = &SiteIndieAuthTokens{}
		}
		pruneExpiredIndieAuthTokens(idx)
		if idx.Tokens == nil {
			idx.Tokens = make(map[string]IndieAuthToken)
		}
		idx.Tokens[hash] = *t
		b, err := encoding.Mode.Marshal(idx)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}
		txnr, err := etcd.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(key), "=", modRev)).
			Then(etcdc.OpPut(key, string(b))).
			Commit()
		if err != nil {
			return fmt.Errorf("etcd write failed: %v", err)
		}
		if txnr.Succeeded {
			return nil
		}
	}
}

func pruneExpiredIndieAuthTokens(idx *SiteIndieAuthTokens) {
	now := time.Now()
	for hash, t := range idx.Tokens {
		if t.ExpiresAt.Before(now) {
			delete(idx.Tokens, hash)
		}
	}
}

// GetIndieAuthToken returns the token record for a token hash, or nil if the
// token is unknown or expired.
func GetIndieAuthToken(ctx context.Context, etcd *etcdc.Client, hash string) (*IndieAuthToken, error) {
	kvs, err := etcd.Get(ctx, IndieAuthTokenKey(hash), etcdc.WithSerializable())
	if err != nil {
		return nil, fmt.Errorf("etcd read failed: %v", err)
	}
	if len(kvs.Kvs) == 0 {
		return nil, nil
	}
	var t IndieAuthToken
	if err := cbor.Unmarshal(kvs.Kvs[0].Value, &t); err != nil {
		return nil, fmt.Errorf("cbor unmarshal failed: %v", err)
	}
	return &t, nil
}

func GetAuthenticatedEnrollment(ctx context.Context, etcd *etcdc.Client, id string) (*AuthenticatedEnrollment, error) {
	kvs, err := etcd.Get(ctx, EnrollmentKey(id), etcdc.WithSerializable())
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
	kvs, err := etcd.Get(ctx, SessionKey(hash), etcdc.WithSerializable())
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
	kvs, err := etcd.Get(ctx, InviteKey(id), etcdc.WithSerializable())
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
	kvs, err := etcd.Get(ctx, UserKey(id), etcdc.WithSerializable())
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

func GetUserSettings(ctx context.Context, etcd *etcdc.Client, id uint64) (*UserSettings, int64, error) {
	kvs, err := etcd.Get(ctx, UserSettingsKey(id), etcdc.WithSerializable())
	if err != nil {
		return nil, 0, fmt.Errorf("etcd read failed: %v", err)
	}
	if len(kvs.Kvs) == 0 {
		return nil, 0, nil
	}
	var s UserSettings
	v := kvs.Kvs[0]
	if err := cbor.Unmarshal(v.Value, &s); err != nil {
		return nil, 0, fmt.Errorf("cbor unmarshal failed: %v", err)
	}
	return &s, v.ModRevision, nil
}

func GetTeam(ctx context.Context, etcd *etcdc.Client, id uint64) (*Team, int64, error) {
	kvs, err := etcd.Get(ctx, TeamKey(id), etcdc.WithSerializable())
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
	kvs, err := etcd.Get(ctx, SiteKey(id), etcdc.WithSerializable())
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

func GetLegos(ctx context.Context, etcd *etcdc.Client, host string) (*Legos, int64, error) {
	kvs, err := etcd.Get(ctx, LegosKey(host), etcdc.WithSerializable())
	if err != nil {
		return nil, 0, fmt.Errorf("etcd read failed: %v", err)
	}
	if len(kvs.Kvs) == 0 {
		return nil, 0, nil
	}
	var l Legos
	if err := cbor.Unmarshal(kvs.Kvs[0].Value, &l); err != nil {
		return nil, 0, fmt.Errorf("cbor unmarshal failed: %v", err)
	}
	return &l, kvs.Kvs[0].ModRevision, nil
}

func GetDomain(ctx context.Context, etcd *etcdc.Client, dom string) (*Domain, int64, error) {
	kvs, err := etcd.Get(ctx, DomainKey(dom), etcdc.WithSerializable())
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

func UpdateDomain(ctx context.Context, etcd *etcdc.Client, d *Domain, modRev int64) (bool, error) {
	b, err := encoding.Mode.Marshal(d)
	if err != nil {
		return false, fmt.Errorf("cbor marshal failed: %v", err)
	}
	key := DomainKey(d.Name)
	txn, err := etcd.Txn(ctx).
		If(etcdc.Compare(etcdc.ModRevision(key), "=", modRev)).
		Then(etcdc.OpPut(key, string(b))).
		Commit()
	if err != nil {
		return false, fmt.Errorf("etcd write failed: %v", err)
	}
	return txn.Succeeded, nil
}

// GetUpload uses serializable read for performance
func GetUpload(ctx context.Context, etcd *etcdc.Client, siteID uint64, id uint64) (*Upload, error) {
	kvs, err := etcd.Get(ctx, UploadKey(siteID, id), etcdc.WithSerializable())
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
	res, err := etcd.Get(ctx, SiteKey(siteID)+"/u/", etcdc.WithPrefix(), etcdc.WithSort(etcdc.SortByCreateRevision, etcdc.SortDescend), etcdc.WithLimit(1))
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
	res, err := etcd.Get(ctx, SiteKey(siteID)+"/l/", etcdc.WithPrefix(), etcdc.WithSort(etcdc.SortByCreateRevision, etcdc.SortDescend), etcdc.WithLimit(1))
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
func GetActiveBundles(ctx context.Context, etcd *etcdc.Client, siteID uint64) ([]ActiveBundle, error) {
	now := time.Now()
	limit := now.Add(LaunchFallthroughTime)

	res, err := etcd.Get(ctx, SiteKey(siteID)+"/l/", etcdc.WithPrefix(), etcdc.WithSort(etcdc.SortByCreateRevision, etcdc.SortDescend), etcdc.WithLimit(LaunchLookbackCount), etcdc.WithSerializable())
	if err != nil {
		return nil, fmt.Errorf("etcd read failed: %v", err)
	}

	var uploads []uint64
	seenUploads := make(map[uint64]struct{})
	uploadLaunchAt := make(map[uint64]time.Time)
	for _, kv := range res.Kvs {
		var l Launch
		if err := cbor.Unmarshal(kv.Value, &l); err != nil {
			return nil, fmt.Errorf("cbor unmarshal failed: %v", err)
		}

		if _, ok := seenUploads[l.UploadID]; !ok {
			seenUploads[l.UploadID] = struct{}{}
			uploads = append(uploads, l.UploadID)
			uploadLaunchAt[l.UploadID] = l.At
		}

		if l.At.Before(limit) {
			break
		}
	}

	var bundles []ActiveBundle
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
			launchAt := uploadLaunchAt[id]
			if launchAt.IsZero() {
				launchAt = now
			}
			bundles = append(bundles, ActiveBundle{
				Bundle:     upload.Bundle,
				LaunchedAt: launchAt,
			})
		}
	}
	return bundles, nil
}

func LookupAPIKey(ctx context.Context, etcd *etcdc.Client, key string) (*APIKeyLookup, error) {
	hash := protocol.Hash(blake3.Sum256([]byte(key)))
	return LookupAPIKeyByHash(ctx, etcd, hash)
}

func LookupAPIKeyByHash(ctx context.Context, etcd *etcdc.Client, hash protocol.Hash) (*APIKeyLookup, error) {
	kvs, err := etcd.Get(ctx, APIKeyLookupKey(hash))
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

func CreateLegos(ctx context.Context, etcd *etcdc.Client, host string, l *Legos) error {
	b, err := encoding.Mode.Marshal(l)
	if err != nil {
		return fmt.Errorf("cbor marshal failed: %v", err)
	}
	_, err = etcd.Put(ctx, LegosKey(host), string(b))
	if err != nil {
		return fmt.Errorf("etcd write failed: %v", err)
	}
	return nil
}

func CreateAPIKeyLookup(ctx context.Context, etcd *etcdc.Client, keyHash protocol.Hash, a *APIKeyLookup) error {
	b, err := encoding.Mode.Marshal(a)
	if err != nil {
		return fmt.Errorf("cbor marshal failed: %v", err)
	}
	_, err = etcd.Put(ctx, APIKeyLookupKey(keyHash), string(b))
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
	_, err = etcd.Put(ctx, UserKey(u.ID), string(b))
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
	_, err = etcd.Put(ctx, TeamKey(t.ID), string(b))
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
	_, err = etcd.Put(ctx, SiteKey(s.ID), string(b))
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
	_, err = etcd.Put(ctx, DomainKey(d.Name), string(b))
	if err != nil {
		return fmt.Errorf("etcd write failed: %v", err)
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
		siteKey := SiteKey(siteID)
		txn, err := etcd.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(siteKey), "=", sm)).
			Then(etcdc.OpPut(siteKey, string(sb)),
				etcdc.OpPut(LaunchKey(siteID, l.ID), string(b))).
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
	_, err = etcd.Put(ctx, ChallengeKey(payload), string(b), etcdc.WithLease(r.ID))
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
	_, err = etcd.Put(ctx, SessionKey(sessionHash), string(b))
	if err != nil {
		return fmt.Errorf("etcd write failed: %v", err)
	}
	return nil
}

func DeleteSession(ctx context.Context, etcd *etcdc.Client, sessionHash protocol.Hash) error {
	_, err := etcd.Delete(ctx, SessionKey(sessionHash))
	if err != nil {
		return fmt.Errorf("etcd delete failed: %v", err)
	}
	return nil
}

func GetKeyRequest(ctx context.Context, etcd *etcdc.Client, id string) (*KeyRequest, int64, error) {
	kvs, err := etcd.Get(ctx, KeyRequestKey(id), etcdc.WithSerializable())
	if err != nil {
		return nil, 0, fmt.Errorf("etcd read failed: %v", err)
	}
	if len(kvs.Kvs) == 0 {
		return nil, 0, nil
	}
	var kr KeyRequest
	if err := cbor.Unmarshal(kvs.Kvs[0].Value, &kr); err != nil {
		return nil, 0, fmt.Errorf("cbor unmarshal failed: %v", err)
	}
	return &kr, kvs.Kvs[0].ModRevision, nil
}

func CreateKeyRequest(ctx context.Context, etcd *etcdc.Client, kr *KeyRequest) error {
	b, err := encoding.Mode.Marshal(kr)
	if err != nil {
		return fmt.Errorf("cbor marshal failed: %v", err)
	}
	r, err := etcd.Lease.Grant(ctx, 600)
	if err != nil {
		return fmt.Errorf("etcd lease failed: %v", err)
	}
	_, err = etcd.Put(ctx, KeyRequestKey(kr.ID), string(b), etcdc.WithLease(r.ID))
	if err != nil {
		return fmt.Errorf("etcd write failed: %v", err)
	}
	return nil
}
