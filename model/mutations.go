package model

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/xmit-co/xmit/protocol"
	"github.com/xmit-co/xmitd/encoding"
	"github.com/xmit-co/xmitd/etcd"
	"github.com/xmit-co/xmitd/shared"
	"github.com/zeebo/blake3"
	etcdc "go.etcd.io/etcd/client/v3"
)

// Key generation functions for etcd paths
func UserKey(userID uint64) string {
	return fmt.Sprintf("/u/%d", userID)
}

func UserSettingsKey(userID uint64) string {
	return fmt.Sprintf("/U/%d", userID)
}

func TeamKey(teamID uint64) string {
	return fmt.Sprintf("/t/%d", teamID)
}

func SiteKey(siteID uint64) string {
	return fmt.Sprintf("/s/%d", siteID)
}

func APIKeyLookupKey(keyHash protocol.Hash) string {
	return fmt.Sprintf("/a/%s", base64.RawURLEncoding.EncodeToString(keyHash[:]))
}

func SessionKey(sessionHash protocol.Hash) string {
	return fmt.Sprintf("/S/%s", base64.RawURLEncoding.EncodeToString(sessionHash[:]))
}

func DomainKey(domain string) string {
	return fmt.Sprintf("/d/%s", domain)
}

func EnrollmentKey(enrollmentID string) string {
	return fmt.Sprintf("/e/%s", enrollmentID)
}

func InviteKey(inviteID string) string {
	return fmt.Sprintf("/i/%s", inviteID)
}

func UploadKey(siteID, uploadID uint64) string {
	return fmt.Sprintf("/s/%d/u/%d", siteID, uploadID)
}

func LaunchKey(siteID, launchID uint64) string {
	return fmt.Sprintf("/s/%d/l/%d", siteID, launchID)
}

func ChallengeKey(payload string) string {
	return fmt.Sprintf("/h/%s", payload)
}

func CertificateKey(domain string) string {
	return fmt.Sprintf("/c/%s", domain)
}

func LegosKey(host string) string {
	return fmt.Sprintf("/R/%s", host)
}

func CounterKey(path string) string {
	return fmt.Sprintf("/C/%s", path)
}

func SiteCounterKey(siteID uint64, counterType string) string {
	return fmt.Sprintf("/C/s/%d/%s", siteID, counterType)
}

func KeyRequestKey(id string) string {
	return fmt.Sprintf("/r/%s", id)
}

type UserMutation struct {
	Name  *string `cbor:"2,keyasint,omitempty"`
	Phone *string `cbor:"6,keyasint,omitempty"`
	Email *string `cbor:"7,keyasint,omitempty"`
}

type NameOnlyMutation struct {
	Name *string `cbor:"1,keyasint,omitempty"`
}

type SettingsMutation struct {
	PublishInstantly *bool   `cbor:"1,keyasint,omitempty"`
	Password         *string `cbor:"2,keyasint,omitempty"`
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
		key := UserKey(userID)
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

func UpdateAPIKey(ctx context.Context, e *etcdc.Client, userID uint64, keyID protocol.Hash, update NameOnlyMutation) error {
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
				If(etcdc.Compare(etcdc.ModRevision(UserKey(userID)), "=", um)).
				Then(etcdc.OpPut(UserKey(userID), string(ub))).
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
				If(etcdc.Compare(etcdc.ModRevision(TeamKey(lookup.Owner)), "=", tm)).
				Then(etcdc.OpPut(TeamKey(lookup.Owner), string(tb))).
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

func UpdateWebPasskey(ctx context.Context, e *etcdc.Client, userID uint64, id string, update NameOnlyMutation) error {
	userKey := UserKey(userID)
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
			return nil
		}
	}
}

func UpdateTeam(ctx context.Context, e *etcdc.Client, userID uint64, teamID uint64, update NameOnlyMutation) error {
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
		teamKey := TeamKey(teamID)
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
			etcdc.Compare(etcdc.ModRevision(TeamKey(teamID)), "=", tm),
		}
		thens := []etcdc.Op{
			etcdc.OpDelete(TeamKey(teamID)),
		}

		for tid := range team.Invites {
			thens = append(thens, etcdc.OpDelete(InviteKey(tid)))
		}

		for aid := range team.APIKeys {
			thens = append(thens, etcdc.OpDelete(APIKeyLookupKey(aid)))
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
			k := UserKey(uid)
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

		teamKey := TeamKey(invite.TeamID)
		userKey := UserKey(userID)
		txnr, err := e.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(teamKey), "=", tm),
				etcdc.Compare(etcdc.ModRevision(userKey), "=", um)).
			Then(etcdc.OpPut(teamKey, string(tb)),
				etcdc.OpPut(userKey, string(ub)),
				etcdc.OpDelete(InviteKey(inviteID))).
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

func InsertEnrollment(ctx context.Context, etcd *etcdc.Client, userID uint64, sessionHash protocol.Hash, enrollment Enrollment) error {
	userKey := UserKey(userID)
	enrollmentKey := EnrollmentKey(enrollment.ID)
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
			CreatedAt:           time.Now(),
			CreatingSessionHash: sessionHash,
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

func StartTeam(ctx context.Context, e *etcdc.Client, userID uint64, name string) error {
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
			ID:   teamID,
			Name: name,
			Users: map[uint64]struct{}{
				userID: {},
			},
			DefaultSettings: SiteSettings{
				PublishInstantly: true,
			},
		}
		tb, err := encoding.Mode.Marshal(team)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}
		txnr, err := e.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(UserKey(userID)), "=", um),
				etcdc.Compare(etcdc.ModRevision(TeamKey(teamID)), "=", 0)).
			Then(
				etcdc.OpPut(UserKey(userID), string(ub)),
				etcdc.OpPut(TeamKey(teamID), string(tb)),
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
				If(etcdc.Compare(etcdc.ModRevision(UserKey(userID)), "=", um)).
				Then(etcdc.OpPut(UserKey(userID), string(ub)),
					etcdc.OpDelete(APIKeyLookupKey(keyID))).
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
				If(etcdc.Compare(etcdc.ModRevision(TeamKey(lookup.Owner)), "=", tm)).
				Then(etcdc.OpPut(TeamKey(lookup.Owner), string(tb)),
					etcdc.OpDelete(APIKeyLookupKey(keyID))).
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
	userKey := UserKey(userID)
	enrollmentKey := EnrollmentKey(keyID)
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

func InsertUserAPIKey(ctx context.Context, e *etcdc.Client, sessionHash protocol.Hash, userID uint64, name string) error {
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
			Name:                name,
			CreatedAt:           time.Now(),
			CreatedBy:           userID,
			CreatingSessionHash: sessionHash,
		}
		ub, err := encoding.Mode.Marshal(user)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}
		session, sm, err := GetSession(ctx, e, sessionHash)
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

		userKey := UserKey(userID)
		sessionKey := SessionKey(sessionHash)

		txnr, err := e.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(userKey), "=", um),
				etcdc.Compare(etcdc.ModRevision(sessionKey), "=", sm)).
			Then(
				etcdc.OpPut(userKey, string(ub)),
				etcdc.OpPut(sessionKey, string(sb)),
				etcdc.OpPut(APIKeyLookupKey(hash), string(lb)),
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

func InsertTeamAPIKey(ctx context.Context, e *etcdc.Client, sessionHash protocol.Hash, userID uint64, teamID uint64, name string) error {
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
			Name:                name,
			CreatedAt:           time.Now(),
			CreatedBy:           userID,
			CreatingSessionHash: sessionHash,
		}
		tb, err := encoding.Mode.Marshal(team)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}
		session, sm, err := GetSession(ctx, e, sessionHash)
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

		teamKey := TeamKey(teamID)
		sessionKey := SessionKey(sessionHash)

		txnr, err := e.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(teamKey), "=", tm),
				etcdc.Compare(etcdc.ModRevision(sessionKey), "=", sm)).
			Then(
				etcdc.OpPut(teamKey, string(tb)),
				etcdc.OpPut(sessionKey, string(sb)),
				etcdc.OpPut(APIKeyLookupKey(hash), string(lb)),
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
		teamKey := TeamKey(teamID)
		userKey := UserKey(removedUserID)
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

func InsertTeamInvite(ctx context.Context, e *etcdc.Client, userID uint64, teamID uint64) (string, error) {
	rnd := make([]byte, 16)
	if _, err := rand.Read(rnd); err != nil {
		return "", fmt.Errorf("invite code generation failed: %v", err)
	}
	code := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(rnd)

	for {
		team, tm, err := GetTeam(ctx, e, teamID)
		if err != nil {
			return code, fmt.Errorf("get team failed: %v", err)
		}
		if team == nil {
			return code, fmt.Errorf("team not found")
		}
		if team.Users == nil {
			return code, fmt.Errorf("team has no users")
		}
		if _, ok := team.Users[userID]; !ok {
			return code, fmt.Errorf("user not in team")
		}

		if team.Invites == nil {
			team.Invites = make(map[string]struct{})
		}
		team.Invites[code] = struct{}{}

		tb, err := encoding.Mode.Marshal(team)
		if err != nil {
			return code, fmt.Errorf("cbor marshal failed: %v", err)
		}

		invite := Invite{
			ID:             code,
			TeamID:         teamID,
			CreatedAt:      time.Now(),
			CreatingUserID: userID,
		}
		ib, err := encoding.Mode.Marshal(invite)
		if err != nil {
			return code, fmt.Errorf("cbor marshal failed: %v", err)
		}

		teamKey := TeamKey(teamID)
		txnr, err := e.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(teamKey), "=", tm)).
			Then(etcdc.OpPut(teamKey, string(tb)), etcdc.OpPut(InviteKey(code), string(ib))).
			Commit()
		if err != nil {
			return code, fmt.Errorf("etcd write failed: %v", err)
		}
		if txnr.Succeeded {
			break
		}
	}
	return code, nil
}

func UpdateDefaultSettings(ctx context.Context, e *etcdc.Client, userID uint64, teamID uint64, mutation SettingsMutation) error {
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
		if mutation.PublishInstantly != nil {
			team.DefaultSettings.PublishInstantly = *mutation.PublishInstantly
		}
		if mutation.Password != nil {
			team.DefaultSettings.Password = *mutation.Password
		}
		tb, err := encoding.Mode.Marshal(team)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}
		key := TeamKey(teamID)
		txnr, err := e.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(key), "=", tm)).
			Then(etcdc.OpPut(key, string(tb))).
			Commit()
		if err != nil {
			return fmt.Errorf("etcd write failed: %v", err)
		}
		if txnr.Succeeded {
			return nil
		}
	}
}

func UpdateSiteSettings(ctx context.Context, e *etcdc.Client, userID uint64, siteID uint64, mutation SettingsMutation) error {
	user, _, err := GetUser(ctx, e, userID)
	if err != nil {
		return fmt.Errorf("get user failed: %v", err)
	}

	for {
		site, sm, err := GetSite(ctx, e, siteID)
		if err != nil {
			return fmt.Errorf("get site failed: %v", err)
		}
		if _, ok := user.Teams[site.TeamID]; !ok {
			return fmt.Errorf("user not in team")
		}
		if mutation.PublishInstantly != nil {
			site.Settings.PublishInstantly = *mutation.PublishInstantly
		}
		if mutation.Password != nil {
			site.Settings.Password = *mutation.Password
		}
		sb, err := encoding.Mode.Marshal(site)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}
		key := SiteKey(siteID)
		txnr, err := e.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(key), "=", sm)).
			Then(etcdc.OpPut(key, string(sb))).
			Commit()
		if err != nil {
			return fmt.Errorf("etcd write failed: %v", err)
		}
		if txnr.Succeeded {
			return nil
		}
	}
}

func UpdateSite(ctx context.Context, e *etcdc.Client, userID uint64, siteID uint64, mutation NameOnlyMutation) error {
	user, _, err := GetUser(ctx, e, userID)
	if err != nil {
		return fmt.Errorf("get user failed: %v", err)
	}

	for {
		site, sm, err := GetSite(ctx, e, siteID)
		if err != nil {
			return fmt.Errorf("get site failed: %v", err)
		}
		if _, ok := user.Teams[site.TeamID]; !ok {
			return fmt.Errorf("user not in team")
		}
		if mutation.Name != nil {
			site.Name = *mutation.Name
		}
		sb, err := encoding.Mode.Marshal(site)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}
		key := SiteKey(siteID)
		txnr, err := e.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(key), "=", sm)).
			Then(etcdc.OpPut(key, string(sb))).
			Commit()
		if err != nil {
			return fmt.Errorf("etcd write failed: %v", err)
		}
		if txnr.Succeeded {
			return nil
		}
	}
}

func LaunchUpload(ctx context.Context, e *etcdc.Client, userID uint64, siteID uint64, uploadID uint64) error {
	site, _, err := GetSite(ctx, e, siteID)
	if err != nil {
		return fmt.Errorf("get site failed: %v", err)
	}
	user, _, err := GetUser(ctx, e, userID)
	if err != nil {
		return fmt.Errorf("get user failed: %v", err)
	}
	if _, ok := user.Teams[site.TeamID]; !ok {
		return fmt.Errorf("user not in team")
	}

	lastLaunch, err := GetLastLaunch(ctx, e, siteID)
	if err != nil {
		return fmt.Errorf("get last launch failed: %v", err)
	}
	if lastLaunch != nil && lastLaunch.UploadID == uploadID {
		return nil
	}

	launchID, err := etcd.IncAndGet(ctx, e, SiteCounterKey(site.ID, "l"))
	if err != nil {
		return fmt.Errorf("could not allocate launch: %v", err)
	}

	if err = CreateLaunch(ctx, e, siteID, &Launch{
		ID:       launchID,
		UploadID: uploadID,
		At:       time.Now(),
		By:       userID,
		SiteID:   siteID,
	}); err != nil {
		return fmt.Errorf("could not create launch: %v", err)
	}

	return nil
}

func DeleteSite(ctx context.Context, e *etcdc.Client, userID uint64, siteID uint64) error {
	for {
		site, sm, err := GetSite(ctx, e, siteID)
		if err != nil {
			return fmt.Errorf("get site failed: %v", err)
		}
		if site == nil {
			return fmt.Errorf("site not found")
		}
		user, _, err := GetUser(ctx, e, userID)
		if err != nil {
			return fmt.Errorf("get user failed: %v", err)
		}
		if _, ok := user.Teams[site.TeamID]; !ok {
			return fmt.Errorf("user not in team")
		}
		team, tm, err := GetTeam(ctx, e, site.TeamID)
		if err != nil {
			return fmt.Errorf("get team failed: %v", err)
		}
		if team == nil {
			return fmt.Errorf("team not found")
		}
		if team.Sites == nil {
			return fmt.Errorf("team has no sites")
		}
		if _, ok := team.Sites[siteID]; !ok {
			return fmt.Errorf("site not in team")
		}
		delete(team.Sites, siteID)
		tb, err := encoding.Mode.Marshal(team)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}
		ifs := []etcdc.Cmp{
			etcdc.Compare(etcdc.ModRevision(SiteKey(site.ID)), "=", sm),
			etcdc.Compare(etcdc.ModRevision(TeamKey(team.ID)), "=", tm),
		}
		thens := []etcdc.Op{
			etcdc.OpDelete(SiteKey(site.ID)),
			etcdc.OpPut(TeamKey(team.ID), string(tb)),
		}
		for domain := range site.Domains {
			d, dm, err := GetDomain(ctx, e, domain)
			if err != nil {
				return fmt.Errorf("get domain failed: %v", err)
			}
			if d == nil {
				return fmt.Errorf("domain not found")
			}
			ifs = append(ifs, etcdc.Compare(etcdc.ModRevision(DomainKey(domain)), "=", dm))
			thens = append(thens,
				etcdc.OpDelete(DomainKey(domain)),
				etcdc.OpDelete(CertificateKey(domain)))
		}
		for u := range site.Uploads {
			thens = append(thens,
				etcdc.OpDelete(UploadKey(siteID, u)),
				etcdc.OpDelete(DomainKey(fmt.Sprintf("%d.%d.%s", u, siteID, shared.OurDomain))),
				etcdc.OpDelete(CertificateKey(fmt.Sprintf("%d.%d.%s", u, siteID, shared.OurDomain))))
		}
		for l := range site.Launches {
			thens = append(thens, etcdc.OpDelete(LaunchKey(siteID, l)))
		}
		txnr, err := e.Txn(ctx).If(ifs...).Then(thens...).Commit()
		if err != nil {
			return fmt.Errorf("etcd write failed: %v", err)
		}
		if txnr.Succeeded {
			return nil
		}
	}
}

func UnmapDomain(ctx context.Context, e *etcdc.Client, userID uint64, siteID uint64, domain string) error {
	user, _, err := GetUser(ctx, e, userID)
	if err != nil {
		return fmt.Errorf("get user failed: %v", err)
	}

	for {
		site, sm, err := GetSite(ctx, e, siteID)
		if err != nil {
			return fmt.Errorf("get site failed: %v", err)
		}
		if _, ok := user.Teams[site.TeamID]; !ok {
			return fmt.Errorf("user not in team")
		}
		if _, ok := site.Domains[domain]; !ok {
			return nil
		}
		delete(site.Domains, domain)
		sb, err := encoding.Mode.Marshal(site)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}
		key := SiteKey(siteID)
		txnr, err := e.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(key), "=", sm)).
			Then(etcdc.OpPut(key, string(sb)),
				etcdc.OpDelete(DomainKey(domain)),
				etcdc.OpDelete(CertificateKey(domain))).
			Commit()
		if err != nil {
			return fmt.Errorf("etcd write failed: %v", err)
		}
		if txnr.Succeeded {
			return nil
		}
	}
}

func MapDomain(ctx context.Context, e *etcdc.Client, userID uint64, siteID uint64, teamID uint64, domain string) error {
	user, _, err := GetUser(ctx, e, userID)
	if err != nil {
		return fmt.Errorf("get user failed: %v", err)
	}

	for {
		site, sm, err := GetSite(ctx, e, siteID)
		if err != nil {
			return fmt.Errorf("get site failed: %v", err)
		}
		if site == nil {
			return fmt.Errorf("site not found")
		}
		if _, ok := user.Teams[site.TeamID]; !ok {
			return fmt.Errorf("user not in team")
		}
		if _, ok := site.Domains[domain]; ok {
			return nil
		}
		if site.TeamID != teamID {
			return fmt.Errorf("the team in DNS (%d) does not match this site (%d)", teamID, site.TeamID)
		}
		existingDomain, _, err := GetDomain(ctx, e, domain)
		if err != nil {
			return fmt.Errorf("get domain failed: %v", err)
		}
		if existingDomain != nil {
			return fmt.Errorf("domain already in use")
		}
		if site.Domains == nil {
			site.Domains = make(map[string]struct{})
		}
		site.Domains[domain] = struct{}{}
		sb, err := encoding.Mode.Marshal(site)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}
		d := Domain{
			Name:   domain,
			SiteID: site.ID,
		}
		db, err := encoding.Mode.Marshal(d)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}
		siteKey := SiteKey(siteID)
		txnr, err := e.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(siteKey), "=", sm),
				etcdc.Compare(etcdc.ModRevision(DomainKey(domain)), "=", 0)).
			Then(etcdc.OpPut(siteKey, string(sb)),
				etcdc.OpPut(DomainKey(domain), string(db))).
			Commit()
		if err != nil {
			return fmt.Errorf("etcd write failed: %v", err)
		}
		if txnr.Succeeded {
			return nil
		}
	}
}

func DeleteUpload(ctx context.Context, e *etcdc.Client, userID uint64, siteID uint64, uploadID uint64) error {
	for {
		site, sm, err := GetSite(ctx, e, siteID)
		if err != nil {
			return fmt.Errorf("get site failed: %v", err)
		}
		if site == nil {
			return fmt.Errorf("site not found")
		}
		user, _, err := GetUser(ctx, e, userID)
		if err != nil {
			return fmt.Errorf("get user failed: %v", err)
		}
		if _, ok := user.Teams[site.TeamID]; !ok {
			return fmt.Errorf("user not in team")
		}
		if _, ok := site.Uploads[uploadID]; !ok {
			return nil
		}
		delete(site.Uploads, uploadID)
		sb, err := encoding.Mode.Marshal(site)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}
		key := SiteKey(siteID)
		txnr, err := e.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(key), "=", sm)).
			Then(etcdc.OpPut(key, string(sb)),
				etcdc.OpDelete(fmt.Sprintf("/s/%d/u/%d", siteID, uploadID)),
				etcdc.OpDelete(fmt.Sprintf("/d/%d.%d.%s", uploadID, siteID, shared.OurDomain)),
				etcdc.OpDelete(fmt.Sprintf("/c/%d.%d.%s", uploadID, siteID, shared.OurDomain))).
			Commit()
		if err != nil {
			return fmt.Errorf("etcd write failed: %v", err)
		}
		if txnr.Succeeded {
			return nil
		}
	}
}

func TransferSite(ctx context.Context, e *etcdc.Client, userID uint64, siteID uint64, newTeamID uint64) error {
	for {
		site, sm, err := GetSite(ctx, e, siteID)
		if err != nil {
			return fmt.Errorf("get site failed: %v", err)
		}
		if site == nil {
			return fmt.Errorf("site not found")
		}
		user, _, err := GetUser(ctx, e, userID)
		if err != nil {
			return fmt.Errorf("get user failed: %v", err)
		}
		if _, ok := user.Teams[site.TeamID]; !ok {
			return fmt.Errorf("user not in previous team")
		}
		if _, ok := user.Teams[newTeamID]; !ok {
			return fmt.Errorf("user not in new team")
		}
		if site.TeamID == newTeamID {
			return nil
		}
		newTeam, ntm, err := GetTeam(ctx, e, newTeamID)
		if err != nil {
			return fmt.Errorf("get team failed: %v", err)
		}
		if newTeam == nil {
			return fmt.Errorf("team not found")
		}
		if newTeam.Sites == nil {
			newTeam.Sites = make(map[uint64]struct{})
		}
		newTeam.Sites[siteID] = struct{}{}
		ntb, err := encoding.Mode.Marshal(newTeam)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}
		oldTeam, otm, err := GetTeam(ctx, e, site.TeamID)
		if err != nil {
			return fmt.Errorf("get team failed: %v", err)
		}
		if oldTeam == nil {
			return fmt.Errorf("previous team not found")
		}
		if oldTeam.Sites == nil {
			return fmt.Errorf("previous team has no sites")
		}
		if _, ok := oldTeam.Sites[siteID]; !ok {
			return fmt.Errorf("site not in previous team")
		}
		delete(oldTeam.Sites, siteID)
		otb, err := encoding.Mode.Marshal(oldTeam)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}
		site.TeamID = newTeamID
		sb, err := encoding.Mode.Marshal(site)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}
		siteKey := SiteKey(siteID)
		oldTeamKey := TeamKey(oldTeam.ID)
		newTeamKey := TeamKey(newTeam.ID)
		txnr, err := e.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(siteKey), "=", sm),
				etcdc.Compare(etcdc.ModRevision(oldTeamKey), "=", otm),
				etcdc.Compare(etcdc.ModRevision(newTeamKey), "=", ntm)).
			Then(etcdc.OpPut(siteKey, string(sb)),
				etcdc.OpPut(oldTeamKey, string(otb)),
				etcdc.OpPut(newTeamKey, string(ntb))).
			Commit()
		if err != nil {
			return fmt.Errorf("etcd write failed: %v", err)
		}
		if txnr.Succeeded {
			return nil
		}
	}
}

func SaveAnalyticsView(ctx context.Context, e *etcdc.Client, userID uint64, name string, view AnalyticsView) error {
	settingsKey := UserSettingsKey(userID)
	for {
		s, sm, err := GetUserSettings(ctx, e, userID)
		if err != nil {
			return fmt.Errorf("get user settings failed: %v", err)
		}
		if s == nil {
			s = &UserSettings{}
			sm = 0
		}
		if s.AnalyticsViews == nil {
			s.AnalyticsViews = make(map[string]AnalyticsView)
		}
		view.Name = name
		s.AnalyticsViews[name] = view
		sb, err := encoding.Mode.Marshal(s)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}
		txnr, err := e.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(settingsKey), "=", sm)).
			Then(etcdc.OpPut(settingsKey, string(sb))).
			Commit()
		if err != nil {
			return fmt.Errorf("etcd write failed: %v", err)
		}
		if txnr.Succeeded {
			return nil
		}
	}
}

func DeleteAnalyticsView(ctx context.Context, e *etcdc.Client, userID uint64, name string) error {
	settingsKey := UserSettingsKey(userID)
	for {
		s, sm, err := GetUserSettings(ctx, e, userID)
		if err != nil {
			return fmt.Errorf("get user settings failed: %v", err)
		}
		if s == nil {
			return nil // nothing to delete
		}
		if s.AnalyticsViews == nil {
			return nil // nothing to delete
		}
		if _, ok := s.AnalyticsViews[name]; !ok {
			return nil // view doesn't exist
		}
		delete(s.AnalyticsViews, name)
		sb, err := encoding.Mode.Marshal(s)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}
		txnr, err := e.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(settingsKey), "=", sm)).
			Then(etcdc.OpPut(settingsKey, string(sb))).
			Commit()
		if err != nil {
			return fmt.Errorf("etcd write failed: %v", err)
		}
		if txnr.Succeeded {
			return nil
		}
	}
}

func AskForCert(ctx context.Context, e *etcdc.Client, domain string) (int64, error) {
	resp, err := e.Put(ctx, CertificateKey(domain), "")
	if err != nil {
		return 0, fmt.Errorf("etcd write failed: %v", err)
	}
	return resp.Header.Revision, nil
}

func ApproveKeyRequestForUser(ctx context.Context, e *etcdc.Client, sessionHash protocol.Hash, userID uint64, requestID string) error {
	kr, _, err := GetKeyRequest(ctx, e, requestID)
	if err != nil {
		return fmt.Errorf("get key request failed: %v", err)
	}
	if kr == nil {
		return fmt.Errorf("key request not found")
	}
	return InsertUserAPIKey(ctx, e, sessionHash, userID, kr.Name)
}

func ApproveKeyRequestForTeam(ctx context.Context, e *etcdc.Client, sessionHash protocol.Hash, userID uint64, teamID uint64, requestID string) error {
	kr, _, err := GetKeyRequest(ctx, e, requestID)
	if err != nil {
		return fmt.Errorf("get key request failed: %v", err)
	}
	if kr == nil {
		return fmt.Errorf("key request not found")
	}
	return InsertTeamAPIKey(ctx, e, sessionHash, userID, teamID, kr.Name)
}
