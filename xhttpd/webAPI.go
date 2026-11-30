package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/fxamacker/cbor/v2"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/redis/go-redis/v9"
	"github.com/xmit-co/xmit/protocol"
	"github.com/xmit-co/xmitd/auth"
	"github.com/xmit-co/xmitd/encoding"
	"github.com/xmit-co/xmitd/etcd"
	"github.com/xmit-co/xmitd/model"
	"github.com/xmit-co/xmitd/shared"
	"github.com/xmit-co/xmitd/storage"
	"github.com/zeebo/blake3"
	etcdc "go.etcd.io/etcd/client/v3"
)

// writeCBOR writes a CBOR response, optionally gzip-compressed based on Accept-Encoding
func writeCBOR(w http.ResponseWriter, r *http.Request, data []byte) {
	if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		if _, err := gz.Write(data); err == nil {
			if err := gz.Close(); err == nil && buf.Len() < len(data) {
				w.Header().Set("Content-Encoding", "gzip")
				w.Header().Set("Content-Type", "application/cbor")
				w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
				_, _ = w.Write(buf.Bytes())
				return
			}
		}
	}
	w.Header().Set("Content-Type", "application/cbor")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	_, _ = w.Write(data)
}

type connection struct {
	server      *server
	ws          *websocket.Conn
	ctx         context.Context
	sessionHash protocol.Hash
	userID      uint64
	teams       map[uint64]struct{}
	isSupport   bool
	session     *model.Session
	ps          *redis.PubSub
	read        map[string]*[]byte
	exposed     map[string][]byte
	subs        map[string]struct{}
	ready       chan struct{}
}

func (s server) createConnection(ctx context.Context, ws *websocket.Conn, sessionHash protocol.Hash) *connection {
	ps := s.redis.Subscribe(ctx)
	return &connection{
		server:      &s,
		ctx:         ctx,
		ws:          ws,
		sessionHash: sessionHash,
		userID:      math.MaxUint64,
		ps:          ps,
		read:        make(map[string]*[]byte),
		exposed:     make(map[string][]byte),
		subs:        make(map[string]struct{}),
		ready:       make(chan struct{}),
	}
}

type Update struct {
	_       struct{} `cbor:",toarray"`
	Key     []byte
	Value   *[]byte
	QueryID uint64
}

type WSMessage struct {
	Loaded  bool      `cbor:"1,keyasint,omitempty"` // Connection fully initialized (transmitted state is complete).
	Updates []Update  `cbor:"2,keyasint,omitempty"`
	Errors  []WSError `cbor:"3,keyasint,omitempty"`
	Acks    []uint64  `cbor:"4,keyasint,omitempty"` // QueryIDs of successfully processed mutations
}

type WSError struct {
	QueryID uint64 `cbor:"1,keyasint,omitempty"`
	Message string `cbor:"2,keyasint"`
}

func (s server) serveWebAPI(w http.ResponseWriter, r *http.Request) {
	var sessionHash protocol.Hash
	if sessionCookie, err := r.Cookie("xmit"); err == nil {
		sessionID, err := base64.RawURLEncoding.DecodeString(sessionCookie.Value)
		if err != nil {
			log.Printf("Could not decode session: %v", err)
		}
		sessionHash = protocol.Hash(blake3.Sum256(sessionID))
	}
	switch r.URL.Path {
	case "/api/web/authn/challenge":
		s.serveWebAuthnChallenge(w, r)
	case "/api/web/authn/enroll":
		s.serveEnrollment(w, r, sessionHash)
	case "/api/web/authn/signin":
		s.serveSignin(w, r, sessionHash)
	case "/api/web/authn/signout":
		s.serveSignout(w, r, sessionHash)
	case "/api/web/indieauth/resolve":
		s.serveXmitIndieAuthResolve(w, r, sessionHash)
	case "/api/web/indieauth/mint":
		s.serveXmitIndieAuthMint(w, r, sessionHash)
	case "/api/web/socket":
		s.serveWS(w, r, sessionHash)
	case "/api/web/status":
		s.serveDomainStatus(w, r, sessionHash)
	case "/api/web/analytics":
		s.serveAnalytics(w, r, sessionHash)
	case "/api/web/tickets/content":
		s.serveTicketContent(w, r, sessionHash)
	default:
		http.NotFound(w, r)
	}
}

func (conn *connection) send(m *WSMessage) error {
	b, err := encoding.Mode.Marshal(m)
	if err != nil {
		return fmt.Errorf("could not marshal message: %w", err)
	}
	return conn.ws.Write(conn.ctx, websocket.MessageBinary, b)
}

func (conn *connection) sendWSError(queryID uint64, message string) error {
	return conn.send(&WSMessage{
		Errors: []WSError{{QueryID: queryID, Message: message}},
	})
}

func (conn *connection) sendAck(queryID uint64) error {
	return conn.send(&WSMessage{
		Acks: []uint64{queryID},
	})
}

func (s server) serveWS(w http.ResponseWriter, r *http.Request, sessionHash protocol.Hash) {
	// WebSocket connections must use HTTP/1.1, not HTTP/2
	// The websocket library doesn't support HTTP/2 yet (RFC 8441)
	if r.ProtoMajor == 2 {
		http.Error(w, "WebSocket connections require HTTP/1.1", http.StatusHTTPVersionNotSupported)
		return
	}

	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		OriginPatterns: []string{
			shared.OurDomain,
			"*." + shared.OurTeam + "." + shared.OurDomain,
		},
	})
	if err != nil {
		internalError(w, err)
		return
	}

	conn := s.createConnection(r.Context(), c, sessionHash)

	if sessionHash == (protocol.Hash{}) {
		close(conn.ready)
		if err := conn.send(&WSMessage{
			Loaded: true,
		}); err != nil {
			log.Printf("Error sending loaded message for empty session: %v", err)
		}
	} else {
		go func() {
			if err := s.keepSessionSynced(conn); err != nil {
				log.Printf("Error syncing session: %v", err)
				_ = c.Close(websocket.StatusInternalError, "sync error")
			}
		}()
	}

	for {
		t, b, err := c.Read(conn.ctx)
		if err != nil {
			if websocket.CloseStatus(err) != -1 {
				return
			}
			log.Printf("Error reading from websocket: %v", err)
			return
		}
		if t == websocket.MessageText {
			_ = c.Close(websocket.StatusProtocolError, "expected binary message")
			return
		}
		var m WSMessage
		if err := cbor.Unmarshal(b, &m); err != nil {
			_ = c.Close(websocket.StatusProtocolError, "invalid CBOR")
			return
		}
		if m.Errors != nil {
			for _, e := range m.Errors {
				log.Printf("Error from client: %v", e.Message)
			}
		}
		if len(m.Updates) > 0 {
			conn.handleClientUpdates(m.Updates)
		}
	}
}

func (s server) serveEnrollment(w http.ResponseWriter, r *http.Request, sessionHash protocol.Hash) {
	bs, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var e model.Enrollment
	if err := cbor.Unmarshal(bs, &e); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	session, _, err := model.GetSession(r.Context(), s.etcd, sessionHash)
	if err != nil {
		internalError(w, err)
		return
	}
	if session == nil {
		userID, err := etcd.IncAndGet(r.Context(), s.etcd, "/C/u")
		if err != nil {
			internalError(w, err)
			return
		}
		if err := model.CreateUser(r.Context(), s.etcd, &model.User{
			ID: userID,
		}); err != nil {
			internalError(w, err)
			return
		}
		if err := model.StartTeam(r.Context(), s.etcd, userID, "my first team"); err != nil {
			internalError(w, err)
			return
		}
		go shared.Announce(shared.AccountCreatedNotification(userID))
		sessionKey := make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, sessionKey[:]); err != nil {
			internalError(w, err)
			return
		}
		session = &model.Session{
			UserID:    userID,
			CreatedAt: time.Now(),
		}
		sessionHash := protocol.Hash(blake3.Sum256(sessionKey))
		if err := model.UpsertSession(r.Context(), s.etcd, sessionHash, session); err != nil {
			internalError(w, err)
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     "xmit",
			Value:    base64.RawURLEncoding.EncodeToString(sessionKey),
			Domain:   r.Host,
			Path:     "/",
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
		})
	}
	if err := model.InsertEnrollment(r.Context(), s.etcd, session.UserID, sessionHash, e); err != nil {
		internalError(w, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s server) serveSignin(w http.ResponseWriter, r *http.Request, sessionHash protocol.Hash) {
	bs, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var signIn model.Signin
	if err = cbor.Unmarshal(bs, &signIn); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	session, _, err := model.GetSession(r.Context(), s.etcd, sessionHash)
	if err != nil {
		internalError(w, err)
		return
	}
	if session != nil {
		http.Error(w, "already signed in", http.StatusBadRequest)
		return
	}
	userID, err := auth.VerifySignIn(r.Context(), s.etcd, signIn)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	sessionKey := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, sessionKey[:]); err != nil {
		internalError(w, err)
		return
	}
	session = &model.Session{
		UserID:    userID,
		CreatedAt: time.Now(),
	}
	sessionHash = protocol.Hash(blake3.Sum256(sessionKey))
	if err := model.UpsertSession(r.Context(), s.etcd, sessionHash, session); err != nil {
		internalError(w, err)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "xmit",
		Value:    base64.RawURLEncoding.EncodeToString(sessionKey),
		Domain:   r.Host,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	w.WriteHeader(http.StatusOK)
}

func (s server) keepSessionSynced(conn *connection) error {
	if err := conn.syncState(true); err != nil {
		return err
	}
	close(conn.ready)
	var ch <-chan time.Time
	for {
		select {
		case msg, ok := <-conn.ps.Channel():
			if !ok {
				return nil
			}
			var val *[]byte
			key := msg.Channel
			if err := cbor.Unmarshal([]byte(msg.Payload), &val); err != nil {
				return fmt.Errorf("could not unmarshal message: %v", err)
			}
			conn.read[key] = val
			ch = time.After(time.Millisecond)
		case <-ch:
			if err := conn.syncState(false); err != nil {
				return err
			}
			ch = nil
		}
	}
}

type traversal struct {
	ctx   context.Context
	conn  *connection
	seen  map[string]struct{}
	built map[string][]byte
}

func (t *traversal) Of(key string) error {
	if _, ok := t.seen[key]; ok {
		return nil
	}
	t.seen[key] = struct{}{}
	if _, ok := t.conn.subs[key]; !ok {
		if err := t.conn.ps.Subscribe(t.conn.ctx, key); err != nil {
			return err
		}
		t.conn.subs[key] = struct{}{}
	}
	if _, ok := t.conn.read[key]; !ok {
		if kvs, err := t.conn.server.etcd.Get(t.ctx, key, etcdc.WithSerializable()); err != nil {
			return fmt.Errorf("could not get %v: %v", key, err)
		} else if len(kvs.Kvs) > 0 {
			t.conn.read[key] = &kvs.Kvs[0].Value
		}
	}
	updates, others, err := t.Extract(key)
	if err != nil {
		return fmt.Errorf("extraction of %v failed: %v", key, err)
	}
	for _, u := range updates {
		v := *u.Value
		t.built[string(u.Key)] = v
	}
	for _, k := range others {
		if err := t.Of(k); err != nil {
			return err
		}
	}
	return nil
}

func censorCredInfo(ci model.CredInfo) model.CredInfo {
	return model.CredInfo{
		Name:      ci.Name,
		CreatedAt: ci.CreatedAt,
		CreatedBy: ci.CreatedBy,
	}
}

func ticketStatusName(status model.TicketStatus) string {
	switch status {
	case model.TicketStatusAwaitingCustomer:
		return "Awaiting Customer"
	case model.TicketStatusAwaitingSupport:
		return "Awaiting Support"
	case model.TicketStatusClosed:
		return "Closed"
	default:
		return "Unknown"
	}
}

// addTicketMessage pins the content from the S3 write through the etcd commit.
func (conn *connection) addTicketMessage(ticketID uint64, isAdmin bool, content string, status *model.TicketStatus) error {
	ctx, cancel := context.WithCancel(conn.ctx)
	defer cancel()
	ctx, err := storage.ProtectUpload(ctx, conn.server.etcd, storage.MessageScope)
	if err != nil {
		return err
	}
	messageObj := struct {
		Content string `cbor:"1,keyasint"`
	}{Content: content}
	contentBytes, err := encoding.Mode.Marshal(messageObj)
	if err != nil {
		return fmt.Errorf("could not marshal message: %w", err)
	}
	contentHash := protocol.Hash(blake3.Sum256(contentBytes))
	contentKey := fmt.Sprintf("m/%s", base64.RawURLEncoding.EncodeToString(contentHash[:]))
	if err := conn.server.store.Put(ctx, contentKey, contentBytes); err != nil {
		return fmt.Errorf("could not store message: %w", err)
	}
	_, err = model.AddTicketMessage(ctx, conn.server.etcd, ticketID, conn.userID, isAdmin, contentHash, status)
	return err
}

func (t *traversal) Extract(key string) ([]Update, []string, error) {
	read := t.conn.read[key]
	if read == nil {
		return nil, nil, nil
	}
	if strings.HasPrefix(key, "/r/") {
		var r model.KeyRequest
		if err := cbor.Unmarshal(*read, &r); err != nil {
			return nil, nil, fmt.Errorf("cbor unmarshal failed: %v", err)
		}
		k, err := encoding.Mode.Marshal([]interface{}{"r", r.ID})
		if err != nil {
			return nil, nil, fmt.Errorf("cbor marshal of key request key failed: %v", err)
		}
		b, err := encoding.Mode.Marshal(r)
		if err != nil {
			return nil, nil, fmt.Errorf("cbor marshal of key request value failed: %v", err)
		}
		return []Update{{Key: k, Value: &b}}, nil, nil
	} else if strings.HasPrefix(key, "/S/") {
		var s model.Session
		if err := cbor.Unmarshal(*read, &s); err != nil {
			return nil, nil, fmt.Errorf("cbor unmarshal failed: %v", err)
		} else {
			t.conn.userID = s.UserID
			t.conn.session = &s
			k, err := encoding.Mode.Marshal("S")
			if err != nil {
				return nil, nil, fmt.Errorf("cbor marshal of session key failed: %v", err)
			}
			b, err := encoding.Mode.Marshal(s)
			if err != nil {
				return nil, nil, fmt.Errorf("cbor marshal of session value failed: %v", err)
			}
			return []Update{{Key: k, Value: &b}}, []string{fmt.Sprintf("/u/%d", s.UserID)}, nil
		}
	} else if strings.HasPrefix(key, "/i/") {
		var i model.Invite
		if err := cbor.Unmarshal(*read, &i); err != nil {
			return nil, nil, fmt.Errorf("cbor unmarshal failed: %v", err)
		}
		k, err := encoding.Mode.Marshal([]interface{}{"i", i.ID})
		if err != nil {
			return nil, nil, fmt.Errorf("cbor marshal of invite key failed: %v", err)
		}
		b, err := encoding.Mode.Marshal(i)
		if err != nil {
			return nil, nil, fmt.Errorf("cbor marshal of invite value failed: %v", err)
		}
		return []Update{{Key: k, Value: &b}}, nil, nil
	} else if strings.HasPrefix(key, "/u/") {
		var u model.User
		if err := cbor.Unmarshal(*read, &u); err != nil {
			return nil, nil, fmt.Errorf("cbor unmarshal failed: %v", err)
		}
		k, err := encoding.Mode.Marshal([]interface{}{"u", u.ID})
		if err != nil {
			return nil, nil, fmt.Errorf("cbor marshal of user key failed: %v", err)
		}
		var toTraverse []string
		var updates []Update
		if t.conn.userID == u.ID {
			// Cache team memberships on connection
			t.conn.teams = u.Teams
			// Check support team membership
			isSupport := false
			if u.Teams != nil && shared.SupportTeam != 0 {
				_, isSupport = u.Teams[shared.SupportTeam]
			}
			t.conn.isSupport = isSupport
			// Always send updated session with correct IsSupport
			if t.conn.session != nil {
				updatedSession := *t.conn.session
				updatedSession.IsSupport = isSupport
				sk, err := encoding.Mode.Marshal("S")
				if err == nil {
					sb, err := encoding.Mode.Marshal(updatedSession)
					if err == nil {
						updates = append(updates, Update{Key: sk, Value: &sb})
					}
				}
			}
			// Traverse teams and user settings
			for teamID := range u.Teams {
				toTraverse = append(toTraverse, fmt.Sprintf("/t/%d", teamID))
			}
			toTraverse = append(toTraverse, fmt.Sprintf("/U/%d", u.ID))
			// Support team members get all tickets
			if isSupport {
				toTraverse = append(toTraverse, "/T/open")
				// Team indexes retain closed tickets. The open index also wakes
				// this traversal when a new team's first ticket is created.
				indexes, err := t.conn.server.etcd.Get(t.ctx, "/T/t/", etcdc.WithPrefix(), etcdc.WithKeysOnly())
				if err != nil {
					return nil, nil, fmt.Errorf("could not list ticket indexes: %w", err)
				}
				for _, index := range indexes.Kvs {
					toTraverse = append(toTraverse, string(index.Key))
				}
			}
		} else {
			u.Phone = ""
			u.Email = ""
			u.APIKeys = nil
			u.WebKeys = nil
			u.Teams = nil
		}
		for k, v := range u.APIKeys {
			u.APIKeys[k] = censorCredInfo(v)
		}
		for k, v := range u.WebKeys {
			u.WebKeys[k] = censorCredInfo(v)
		}
		b, err := encoding.Mode.Marshal(u)
		if err != nil {
			return nil, nil, fmt.Errorf("cbor marshal of user value failed: %v", err)
		}
		updates = append(updates, Update{Key: k, Value: &b})
		return updates, toTraverse, nil
	} else if strings.HasPrefix(key, "/U/") {
		var s model.UserSettings
		if err := cbor.Unmarshal(*read, &s); err != nil {
			return nil, nil, fmt.Errorf("cbor unmarshal failed: %v", err)
		}
		k, err := encoding.Mode.Marshal("U")
		if err != nil {
			return nil, nil, fmt.Errorf("cbor marshal of user settings key failed: %v", err)
		}
		b, err := encoding.Mode.Marshal(s)
		if err != nil {
			return nil, nil, fmt.Errorf("cbor marshal of user settings value failed: %v", err)
		}
		return []Update{{Key: k, Value: &b}}, nil, nil
	} else if strings.HasPrefix(key, "/t/") {
		var t model.Team
		var toTraverse []string
		if err := cbor.Unmarshal(*read, &t); err != nil {
			return nil, nil, fmt.Errorf("cbor unmarshal failed: %v", err)
		}
		for k, v := range t.APIKeys {
			t.APIKeys[k] = censorCredInfo(v)
		}
		k, err := encoding.Mode.Marshal([]interface{}{"t", t.ID})
		if err != nil {
			return nil, nil, fmt.Errorf("cbor marshal of team key failed: %v", err)
		}
		for k := range t.Users {
			toTraverse = append(toTraverse, fmt.Sprintf("/u/%d", k))
		}
		for k := range t.Invites {
			toTraverse = append(toTraverse, fmt.Sprintf("/i/%s", k))
		}
		for k := range t.Sites {
			toTraverse = append(toTraverse, fmt.Sprintf("/s/%d", k))
		}
		// Traverse team's tickets
		toTraverse = append(toTraverse, fmt.Sprintf("/T/t/%d", t.ID))
		return []Update{{Key: k, Value: read}}, toTraverse, nil
	} else if strings.HasPrefix(key, "/d/") {
		var d model.Domain
		if err := cbor.Unmarshal(*read, &d); err != nil {
			return nil, nil, fmt.Errorf("cbor unmarshal failed: %v", err)
		}
		k, err := encoding.Mode.Marshal([]interface{}{"d", d.Name})
		if err != nil {
			return nil, nil, fmt.Errorf("cbor marshal of domain key failed: %v", err)
		}
		// Only send CertStatus to the client, not the full domain record
		type domainView struct {
			Cert *model.CertStatus `cbor:"5,keyasint,omitempty"`
		}
		dv := domainView{Cert: d.Cert}
		b, err := encoding.Mode.Marshal(dv)
		if err != nil {
			return nil, nil, fmt.Errorf("cbor marshal of domain value failed: %v", err)
		}
		return []Update{{Key: k, Value: &b}}, nil, nil
	} else if strings.HasPrefix(key, "/IAS/") {
		siteID, err := strconv.ParseUint(strings.TrimPrefix(key, "/IAS/"), 10, 64)
		if err != nil {
			return nil, nil, fmt.Errorf("could not parse site ID: %v", err)
		}
		var idx model.SiteIndieAuthTokens
		if err := cbor.Unmarshal(*read, &idx); err != nil {
			return nil, nil, fmt.Errorf("cbor unmarshal failed: %v", err)
		}
		// Entries are pruned lazily; hide tokens that already expired.
		now := time.Now()
		for hash, t := range idx.Tokens {
			if t.ExpiresAt.Before(now) {
				delete(idx.Tokens, hash)
			}
		}
		if len(idx.Tokens) == 0 {
			return nil, nil, nil
		}
		k, err := encoding.Mode.Marshal([]interface{}{"s", siteID, "ia"})
		if err != nil {
			return nil, nil, fmt.Errorf("cbor marshal of IndieAuth tokens key failed: %v", err)
		}
		b, err := encoding.Mode.Marshal(idx.Tokens)
		if err != nil {
			return nil, nil, fmt.Errorf("cbor marshal of IndieAuth tokens value failed: %v", err)
		}
		return []Update{{Key: k, Value: &b}}, nil, nil
	} else if strings.HasPrefix(key, "/s/") {
		slashes := strings.Count(key, "/")
		if slashes == 2 {
			var s model.Site
			if err := cbor.Unmarshal(*read, &s); err != nil {
				return nil, nil, fmt.Errorf("cbor unmarshal failed: %v", err)
			}
			k, err := encoding.Mode.Marshal([]interface{}{"s", s.ID})
			if err != nil {
				return nil, nil, fmt.Errorf("cbor marshal of site key failed: %v", err)
			}
			var toTraverse []string
			for k := range s.Uploads {
				toTraverse = append(toTraverse, fmt.Sprintf("/s/%d/u/%d", s.ID, k))
			}
			for k := range s.Launches {
				toTraverse = append(toTraverse, fmt.Sprintf("/s/%d/l/%d", s.ID, k))
			}
			for domain := range s.Domains {
				toTraverse = append(toTraverse, fmt.Sprintf("/d/%s", domain))
			}
			toTraverse = append(toTraverse, model.SiteIndieAuthTokensKey(s.ID))
			return []Update{{Key: k, Value: read}}, toTraverse, nil
		} else {
			parts := strings.Split(key, "/")
			if len(parts) < 4 {
				return nil, nil, fmt.Errorf("site subkey too short")
			}
			if parts[3] == "u" {
				var u model.Upload
				if err := cbor.Unmarshal(*read, &u); err != nil {
					return nil, nil, fmt.Errorf("cbor unmarshal failed: %v", err)
				}
				k, err := encoding.Mode.Marshal([]interface{}{"s", u.SiteID, "u", u.ID})
				if err != nil {
					return nil, nil, fmt.Errorf("cbor marshal of upload key failed: %v", err)
				}
				return []Update{{Key: k, Value: read}}, nil, nil
			} else if parts[3] == "l" {
				var l model.Launch
				if err := cbor.Unmarshal(*read, &l); err != nil {
					return nil, nil, fmt.Errorf("cbor unmarshal failed: %v", err)
				}
				k, err := encoding.Mode.Marshal([]interface{}{"s", l.SiteID, "l", l.ID})
				if err != nil {
					return nil, nil, fmt.Errorf("cbor marshal of launch key failed: %v", err)
				}
				return []Update{{Key: k, Value: read}}, nil, nil
			}
		}
	} else if strings.HasPrefix(key, "/T/") {
		parts := strings.Split(key, "/")
		// /T/open - Index of all non-closed tickets for support team
		if key == "/T/open" {
			var ot model.OpenTickets
			if err := cbor.Unmarshal(*read, &ot); err != nil {
				return nil, nil, fmt.Errorf("cbor unmarshal failed: %v", err)
			}
			k, err := encoding.Mode.Marshal([]interface{}{"T", "open"})
			if err != nil {
				return nil, nil, fmt.Errorf("cbor marshal of open tickets key failed: %v", err)
			}
			var toTraverse []string
			for ticketID := range ot.Tickets {
				toTraverse = append(toTraverse, fmt.Sprintf("/T/%d", ticketID))
			}
			return []Update{{Key: k, Value: read}}, toTraverse, nil
		}
		// /T/t/{teamID} - TeamTickets mapping
		if len(parts) == 4 && parts[2] == "t" {
			var tt model.TeamTickets
			if err := cbor.Unmarshal(*read, &tt); err != nil {
				return nil, nil, fmt.Errorf("cbor unmarshal failed: %v", err)
			}
			var toTraverse []string
			for ticketID := range tt.Tickets {
				toTraverse = append(toTraverse, fmt.Sprintf("/T/%d", ticketID))
			}
			// Don't send TeamTickets to client, just traverse to tickets
			return nil, toTraverse, nil
		}
		// /T/{ticketID} - Ticket
		if len(parts) == 3 {
			var ticket model.Ticket
			if err := cbor.Unmarshal(*read, &ticket); err != nil {
				return nil, nil, fmt.Errorf("cbor unmarshal failed: %v", err)
			}
			k, err := encoding.Mode.Marshal([]interface{}{"T", ticket.ID})
			if err != nil {
				return nil, nil, fmt.Errorf("cbor marshal of ticket key failed: %v", err)
			}
			// Traverse message refs
			var toTraverse []string
			for i := uint64(1); i <= ticket.MessageCount; i++ {
				toTraverse = append(toTraverse, fmt.Sprintf("/T/%d/m/%d", ticket.ID, i))
			}
			return []Update{{Key: k, Value: read}}, toTraverse, nil
		}
		// /T/{ticketID}/m/{messageID} - TicketMessageRef
		if len(parts) == 5 && parts[3] == "m" {
			var ref model.TicketMessageRef
			if err := cbor.Unmarshal(*read, &ref); err != nil {
				return nil, nil, fmt.Errorf("cbor unmarshal failed: %v", err)
			}
			k, err := encoding.Mode.Marshal([]interface{}{"T", ref.TicketID, "m", ref.ID})
			if err != nil {
				return nil, nil, fmt.Errorf("cbor marshal of message ref key failed: %v", err)
			}
			return []Update{{Key: k, Value: read}}, nil, nil
		}
	}
	return nil, nil, fmt.Errorf("we don't know how to extract from %s", key)
}

func (conn *connection) syncState(sendLoaded bool) error {
	t := &traversal{
		ctx:   conn.ctx,
		conn:  conn,
		seen:  make(map[string]struct{}),
		built: make(map[string][]byte),
	}
	if err := t.Of(fmt.Sprintf("/S/%s", base64.RawURLEncoding.EncodeToString(conn.sessionHash[:]))); err != nil {
		return fmt.Errorf("could not traverse session: %v", err)
	}
	dropped := make([]string, 0, len(conn.subs))
	for sub := range conn.subs {
		if _, found := t.seen[sub]; !found {
			dropped = append(dropped, sub)
		}
	}
	var toSend []Update
	for k := range conn.exposed {
		if _, found := t.built[k]; !found {
			toSend = append(toSend, Update{Key: []byte(k)})
		}
	}
	for k, v := range t.built {
		if !bytes.Equal(conn.exposed[k], v) {
			toSend = append(toSend, Update{Key: []byte(k), Value: &v})
		}
	}
	if len(toSend) > 0 || sendLoaded {
		if err := conn.send(&WSMessage{
			Loaded:  sendLoaded,
			Updates: toSend,
		}); err != nil {
			return err
		}
		conn.exposed = t.built
	}
	if len(dropped) > 0 {
		if err := conn.ps.Unsubscribe(conn.ctx, dropped...); err != nil {
			return err
		}
		for _, u := range dropped {
			delete(conn.subs, u)
			delete(conn.read, u)
		}
	}
	return nil
}

func (conn *connection) handleClientUpdates(updates []Update) {
	select {
	case <-conn.ready:
	case <-conn.ctx.Done():
		return
	}
	for _, u := range updates {
		qid := u.QueryID
		var key interface{}
		if err := cbor.Unmarshal(u.Key, &key); err != nil {
			_ = conn.sendWSError(qid, fmt.Sprintf("Could not parse key: %v", err))
			continue
		}
		switch key {
		case "t":
			if err := model.StartTeam(conn.ctx, conn.server.etcd, conn.userID, ""); err != nil {
				_ = conn.sendWSError(qid, fmt.Sprintf("Could not create team: %v", err))
			} else {
				_ = conn.sendAck(qid)
			}
			continue
		case "u":
			if err := model.UpdateUser(conn.ctx, conn.server.etcd, conn.userID, *u.Value); err != nil {
				_ = conn.sendWSError(qid, fmt.Sprintf("Could not update user: %v", err))
			} else {
				_ = conn.sendAck(qid)
			}
			continue
		case "k":
			if err := model.InsertUserAPIKey(conn.ctx, conn.server.etcd, conn.sessionHash, conn.userID, ""); err != nil {
				_ = conn.sendWSError(qid, fmt.Sprintf("Could not create API key: %v", err))
			} else {
				_ = conn.sendAck(qid)
			}
			continue
		default:
			var parts []interface{}
			var ok bool
			if parts, ok = key.([]interface{}); !ok {
				_ = conn.sendWSError(qid, "Could not parse key")
				continue
			}
			if len(parts) < 2 {
				_ = conn.sendWSError(qid, "Key too short")
				continue
			}
			switch parts[0] {
			case "k":
				keyID := protocol.Hash(parts[1].([]byte))
				if u.Value == nil {
					if err := model.DeleteAPIKey(conn.ctx, conn.server.etcd, conn.userID, keyID); err != nil {
						_ = conn.sendWSError(qid, fmt.Sprintf("Could not delete API key: %v", err))
					} else {
						_ = conn.sendAck(qid)
					}
				} else {
					var update model.NameOnlyMutation
					if err := cbor.Unmarshal(*u.Value, &update); err != nil {
						_ = conn.sendWSError(qid, "Could not parse API key update")
					} else {
						if err := model.UpdateAPIKey(conn.ctx, conn.server.etcd, conn.userID, keyID, update); err != nil {
							_ = conn.sendWSError(qid, fmt.Sprintf("Could not update API key: %v", err))
						} else {
							_ = conn.sendAck(qid)
						}
					}
				}
				continue
			case "r":
				// Key request: ["r", requestID]
				if len(parts) < 2 {
					_ = conn.sendWSError(qid, "Key request ID missing")
					continue
				}
				requestID, ok := parts[1].(string)
				if !ok {
					_ = conn.sendWSError(qid, "Invalid key request ID")
					continue
				}

				// If value is nil, this is a subscription request, not an approval
				if u.Value == nil {
					// Subscribe to the key request for reading
					key := model.KeyRequestKey(requestID)
					t := &traversal{
						ctx:   conn.ctx,
						conn:  conn,
						seen:  make(map[string]struct{}),
						built: make(map[string][]byte),
					}
					if err := t.Of(key); err != nil {
						_ = conn.sendWSError(qid, fmt.Sprintf("Could not subscribe to key request: %v", err))
						continue
					}
					// Build updates by comparing new built state with exposed state
					var toSend []Update
					for k, v := range t.built {
						if !bytes.Equal(conn.exposed[k], v) {
							toSend = append(toSend, Update{Key: []byte(k), Value: &v})
						}
					}
					if len(toSend) > 0 {
						if err := conn.send(&WSMessage{Updates: toSend}); err != nil {
							log.Printf("Error sending updates: %v", err)
						}
						// Update exposed state with new data
						for k, v := range t.built {
							conn.exposed[k] = v
						}
					}
					_ = conn.sendAck(qid)
					continue
				}
				var approvalData struct {
					TeamID *uint64 `cbor:"1,keyasint,omitempty"`
				}
				if err := cbor.Unmarshal(*u.Value, &approvalData); err != nil {
					_ = conn.sendWSError(qid, "Could not parse key request approval")
					continue
				}

				// Approve the key request
				var apiKey string
				var approvalErr error
				if approvalData.TeamID != nil {
					// Approve for team
					if err := model.ApproveKeyRequestForTeam(conn.ctx, conn.server.etcd, conn.sessionHash, conn.userID, *approvalData.TeamID, requestID); err != nil {
						_ = conn.sendWSError(qid, fmt.Sprintf("Could not approve key request for team: %v", err))
						continue
					}
					// Get the created API key from session
					session, _, err := model.GetSession(conn.ctx, conn.server.etcd, conn.sessionHash)
					if err != nil {
						_ = conn.sendWSError(qid, fmt.Sprintf("Could not get session: %v", err))
						continue
					}
					// Find the most recently created key
					for _, key := range session.CreatedAPIKeys {
						apiKey = key
						break
					}
				} else {
					// Approve for user
					if err := model.ApproveKeyRequestForUser(conn.ctx, conn.server.etcd, conn.sessionHash, conn.userID, requestID); err != nil {
						_ = conn.sendWSError(qid, fmt.Sprintf("Could not approve key request for user: %v", err))
						continue
					}
					// Get the created API key from session
					session, _, err := model.GetSession(conn.ctx, conn.server.etcd, conn.sessionHash)
					if err != nil {
						_ = conn.sendWSError(qid, fmt.Sprintf("Could not get session: %v", err))
						continue
					}
					// Find the most recently created key
					for _, key := range session.CreatedAPIKeys {
						apiKey = key
						break
					}
				}

				// Update the key request with the actual API key
				for {
					kr, modRev, err := model.GetKeyRequest(conn.ctx, conn.server.etcd, requestID)
					if err != nil {
						_ = conn.sendWSError(qid, fmt.Sprintf("Could not get key request: %v", err))
						approvalErr = err
						break
					}
					if kr == nil {
						_ = conn.sendWSError(qid, "Key request not found")
						approvalErr = fmt.Errorf("key request not found")
						break
					}
					kr.Key = apiKey
					krBytes, err := encoding.Mode.Marshal(kr)
					if err != nil {
						_ = conn.sendWSError(qid, fmt.Sprintf("Could not marshal key request: %v", err))
						approvalErr = err
						break
					}
					txn, err := conn.server.etcd.Txn(conn.ctx).
						If(etcdc.Compare(etcdc.ModRevision(model.KeyRequestKey(requestID)), "=", modRev)).
						Then(etcdc.OpPut(model.KeyRequestKey(requestID), string(krBytes))).
						Commit()
					if err != nil {
						_ = conn.sendWSError(qid, fmt.Sprintf("Could not update key request: %v", err))
						approvalErr = err
						break
					}
					if txn.Succeeded {
						break
					}
				}
				if approvalErr == nil {
					_ = conn.sendAck(qid)
				}
				continue
			case "p":
				keyID := parts[1].(string)
				if u.Value == nil {
					if err := model.DeleteWebPasskey(conn.ctx, conn.server.etcd, conn.userID, keyID); err != nil {
						_ = conn.sendWSError(qid, fmt.Sprintf("Could not delete web passkey: %v", err))
					} else {
						_ = conn.sendAck(qid)
					}
				} else {
					var update model.NameOnlyMutation
					if err := cbor.Unmarshal(*u.Value, &update); err != nil {
						_ = conn.sendWSError(qid, "Could not parse web passkey update")
					} else {
						if err := model.UpdateWebPasskey(conn.ctx, conn.server.etcd, conn.userID, keyID, update); err != nil {
							_ = conn.sendWSError(qid, fmt.Sprintf("Could not update web passkey: %v", err))
						} else {
							_ = conn.sendAck(qid)
						}
					}
				}
				continue
			case "i":
				inviteID := parts[1].(string)
				if err := model.AcceptInvite(conn.ctx, conn.server.etcd, conn.userID, inviteID); err != nil {
					_ = conn.sendWSError(qid, fmt.Sprintf("Could not accept invite: %v", err))
				} else {
					_ = conn.sendAck(qid)
				}
				continue
			case "t":
				if teamID, ok := parts[1].(uint64); !ok {
					_ = conn.sendWSError(qid, "Could not parse team ID")
					continue
				} else {
					if len(parts) == 2 {
						if u.Value == nil {
							if err := model.DeleteTeam(conn.ctx, conn.server.etcd, conn.userID, teamID); err != nil {
								_ = conn.sendWSError(qid, fmt.Sprintf("Could not delete team: %v", err))
							} else {
								_ = conn.sendAck(qid)
							}
						} else {
							var update model.NameOnlyMutation
							if err := cbor.Unmarshal(*u.Value, &update); err != nil {
								_ = conn.sendWSError(qid, "Could not parse team update")
							} else {
								if err := model.UpdateTeam(conn.ctx, conn.server.etcd, conn.userID, teamID, update); err != nil {
									_ = conn.sendWSError(qid, fmt.Sprintf("Could not update team: %v", err))
								} else {
									_ = conn.sendAck(qid)
								}
							}
						}
						continue
					} else {
						switch parts[2] {
						case "k":
							if err := model.InsertTeamAPIKey(conn.ctx, conn.server.etcd, conn.sessionHash, conn.userID, teamID, ""); err != nil {
								_ = conn.sendWSError(qid, fmt.Sprintf("Could not create API key: %v", err))
							} else {
								_ = conn.sendAck(qid)
							}
							continue
						case "i":
							if _, err := model.InsertTeamInvite(conn.ctx, conn.server.etcd, conn.userID, teamID); err != nil {
								_ = conn.sendWSError(qid, fmt.Sprintf("Could not create invite: %v", err))
							} else {
								_ = conn.sendAck(qid)
							}
							continue
						case "s":
							if u.Value == nil {
								_ = conn.sendWSError(qid, "Team settings update missing")
								continue
							}
							var update model.SettingsMutation
							if err := cbor.Unmarshal(*u.Value, &update); err != nil {
								_ = conn.sendWSError(qid, "Could not parse team settings update")
								continue
							}
							if err := model.UpdateDefaultSettings(conn.ctx, conn.server.etcd, conn.userID, teamID, update); err != nil {
								_ = conn.sendWSError(qid, fmt.Sprintf("Could not update default settings: %v", err))
							} else {
								_ = conn.sendAck(qid)
							}
							continue
						case "u":
							if len(parts) < 4 {
								_ = conn.sendWSError(qid, "Team user key too short")
							} else {
								if removedUserID, ok := parts[3].(uint64); !ok {
									_ = conn.sendWSError(qid, "Could not parse team user ID")
								} else if err := model.RemoveMember(conn.ctx, conn.server.etcd, conn.userID, teamID, removedUserID); err != nil {
									_ = conn.sendWSError(qid, fmt.Sprintf("Could not remove member: %v", err))
								} else {
									_ = conn.sendAck(qid)
								}
							}
							continue
						}
					}
				}
			case "v":
				// Analytics view: ["v", viewName]
				viewName, ok := parts[1].(string)
				if !ok {
					_ = conn.sendWSError(qid, "Could not parse analytics view name")
					continue
				}
				if u.Value == nil {
					if err := model.DeleteAnalyticsView(conn.ctx, conn.server.etcd, conn.userID, viewName); err != nil {
						_ = conn.sendWSError(qid, fmt.Sprintf("Could not delete analytics view: %v", err))
					} else {
						_ = conn.sendAck(qid)
					}
				} else {
					var view model.AnalyticsView
					if err := cbor.Unmarshal(*u.Value, &view); err != nil {
						_ = conn.sendWSError(qid, "Could not parse analytics view")
					} else {
						if err := model.SaveAnalyticsView(conn.ctx, conn.server.etcd, conn.userID, viewName, view); err != nil {
							_ = conn.sendWSError(qid, fmt.Sprintf("Could not save analytics view: %v", err))
						} else {
							_ = conn.sendAck(qid)
						}
					}
				}
				continue
			case "s":
				if siteID, ok := parts[1].(uint64); !ok {
					_ = conn.sendWSError(qid, "Could not parse site ID")
					continue
				} else {
					switch len(parts) {
					case 2:
						if u.Value == nil {
							if err := model.DeleteSite(conn.ctx, conn.server.etcd, conn.userID, siteID); err != nil {
								_ = conn.sendWSError(qid, fmt.Sprintf("Could not delete site: %v", err))
							} else {
								_ = conn.sendAck(qid)
							}
						} else {
							var update model.NameOnlyMutation
							if err := cbor.Unmarshal(*u.Value, &update); err != nil {
								_ = conn.sendWSError(qid, "Could not parse site update")
							} else {
								if err := model.UpdateSite(conn.ctx, conn.server.etcd, conn.userID, siteID, update); err != nil {
									_ = conn.sendWSError(qid, fmt.Sprintf("Could not update site: %v", err))
								} else {
									_ = conn.sendAck(qid)
								}
							}
						}
						continue
					case 3:
						switch parts[2] {
						case "s":
							if u.Value == nil {
								_ = conn.sendWSError(qid, "Site settings update missing")
								continue
							}
							var update model.SettingsMutation
							if err := cbor.Unmarshal(*u.Value, &update); err != nil {
								_ = conn.sendWSError(qid, "Could not parse site settings update")
								continue
							}
							if err := model.UpdateSiteSettings(conn.ctx, conn.server.etcd, conn.userID, siteID, update); err != nil {
								_ = conn.sendWSError(qid, fmt.Sprintf("Could not update site settings: %v", err))
							} else {
								_ = conn.sendAck(qid)
							}
							continue
						}
					case 4:
						switch parts[2] {
						case "u":
							if uploadID, ok := parts[3].(uint64); !ok {
								_ = conn.sendWSError(qid, "Could not parse site subkey ID")
							} else {
								if u.Value == nil {
									if err := model.DeleteUpload(conn.ctx, conn.server.etcd, conn.userID, siteID, uploadID); err != nil {
										_ = conn.sendWSError(qid, fmt.Sprintf("Could not delete upload: %v", err))
									} else {
										_ = conn.sendAck(qid)
									}
								} else if err := model.LaunchUpload(conn.ctx, conn.server.etcd, conn.userID, siteID, uploadID); err != nil {
									_ = conn.sendWSError(qid, fmt.Sprintf("Could not launch upload: %v", err))
								} else {
									_ = conn.sendAck(qid)
								}
							}
							continue
						case "d":
							if domain, ok := parts[3].(string); !ok {
								_ = conn.sendWSError(qid, "Could not parse domain")
							} else {
								if u.Value == nil {
									if err := model.UnmapDomain(conn.ctx, conn.server.etcd, conn.userID, siteID, domain); err != nil {
										_ = conn.sendWSError(qid, fmt.Sprintf("Could not unmap domain: %v", err))
									} else {
										_ = conn.sendAck(qid)
									}
								} else {
									var teamID uint64
									var domainErr error
									for _, suffix := range shared.FreeForAllSuffixes {
										if strings.HasSuffix(domain, suffix) {
											site, _, err := model.GetSite(conn.ctx, conn.server.etcd, siteID)
											if err != nil {
												_ = conn.sendWSError(qid, fmt.Sprintf("Could not get site: %v", err))
												domainErr = err
												break
											}
											teamID = site.TeamID
										}
									}
									if domainErr != nil {
										continue
									}
									if teamID == 0 {
										var err error
										if teamID, err = conn.server.findTeamID(conn.ctx, domain); err != nil {
											_ = conn.sendWSError(qid, err.Error())
											continue
										}
									}
									// Check if cert issuance is paused for this domain
									domRecord, _, _ := model.GetDomain(conn.ctx, conn.server.etcd, domain)
									if domRecord != nil && domRecord.Cert != nil && domRecord.Cert.Paused {
										_ = conn.sendWSError(qid, fmt.Sprintf("Certificate issuance is paused for %s after %d failures. To unpause: https://%s/api/unpause/%s", domain, domRecord.Cert.Failures, shared.OurDomain, domain))
										continue
									}

									certKvs, err := conn.server.etcd.Get(conn.ctx, fmt.Sprintf("/c/%s", domain), etcdc.WithKeysOnly(), etcdc.WithSerializable())
									if err != nil {
										_ = conn.sendWSError(qid, fmt.Sprintf("Could not get cert: %v", err))
										continue
									}
									if len(certKvs.Kvs) == 0 {
										// Check domain is reachable before attempting cert issuance
										if err := shared.CheckDomainReachable(conn.ctx, domain); err != nil {
											conn.trackCertFailure(domain, err)
											_ = conn.sendWSError(qid, fmt.Sprintf("Domain not reachable: %v", err))
											continue
										}

										var domains []string
										if strings.HasPrefix(domain, "www.") {
											domains = []string{domain}
										} else {
											domains = []string{domain, "www." + domain}
										}
										res, err := conn.server.lego.Certificate.Obtain(certificate.ObtainRequest{
											Domains: domains,
											Bundle:  true,
										})
										if err != nil {
											// Track the failure
											conn.trackCertFailure(domain, err)
											_ = conn.sendWSError(qid, fmt.Sprintf("Could not obtain cert: %v", err))
											continue
										}
										// Success - clear any failure status
										conn.clearCertFailures(domain)

										pair := shared.CertPair{
											Cert: res.Certificate,
											Key:  res.PrivateKey,
										}
										b, err := encoding.Mode.Marshal(pair)
										if err != nil {
											_ = conn.sendWSError(qid, fmt.Sprintf("Could not marshal cert: %v", err))
											continue
										}
										_, err = conn.server.etcd.Put(conn.ctx, "/c/"+domain, string(b))
										if err != nil {
											_ = conn.sendWSError(qid, fmt.Sprintf("Could not save cert: %v", err))
											continue
										}
									}
									if err := model.MapDomain(conn.ctx, conn.server.etcd, conn.userID, siteID, teamID, domain); err != nil {
										_ = conn.sendWSError(qid, fmt.Sprintf("Could not map domain: %v", err))
									} else {
										_ = conn.sendAck(qid)
									}
								}
								continue
							}
						case "t":
							if teamID, ok := parts[3].(uint64); !ok {
								_ = conn.sendWSError(qid, "Could not parse team ID")
							} else if err := model.TransferSite(conn.ctx, conn.server.etcd, conn.userID, siteID, teamID); err != nil {
								_ = conn.sendWSError(qid, fmt.Sprintf("Could not transfer: %v", err))
							} else {
								_ = conn.sendAck(qid)
							}
							continue
						case "ia":
							if hash, ok := parts[3].(string); !ok {
								_ = conn.sendWSError(qid, "Could not parse token hash")
							} else if u.Value != nil {
								_ = conn.sendWSError(qid, "IndieAuth tokens can only be revoked")
							} else if err := model.RevokeSiteIndieAuthToken(conn.ctx, conn.server.etcd, conn.userID, siteID, hash); err != nil {
								_ = conn.sendWSError(qid, fmt.Sprintf("Could not revoke token: %v", err))
							} else {
								_ = conn.sendAck(qid)
							}
							continue
						}
					}
				}
			case "T":
				// Ticket operations: ["T", teamID] for new, ["T", ticketID] for update, ["T", ticketID, "m"] for message
				if len(parts) == 2 {
					// Check if this is a create or update by looking at the value
					teamOrTicketID, ok := parts[1].(uint64)
					if !ok {
						_ = conn.sendWSError(qid, "Could not parse ID")
						continue
					}

					if u.Value != nil {
						// Check if value contains a title (create) or title/status (update)
						var createReq struct {
							Title   *string             `cbor:"1,keyasint,omitempty"`
							Status  *model.TicketStatus `cbor:"2,keyasint,omitempty"`
							Message *string             `cbor:"3,keyasint,omitempty"`
						}
						if err := cbor.Unmarshal(*u.Value, &createReq); err != nil {
							_ = conn.sendWSError(qid, "Could not parse request")
							continue
						}

						// Try to get it as a ticket first
						ticket, _, err := model.GetTicket(conn.ctx, conn.server.etcd, teamOrTicketID)
						if err != nil {
							_ = conn.sendWSError(qid, fmt.Sprintf("Could not get ticket: %v", err))
							continue
						}

						if ticket != nil {
							// This is an update to an existing ticket
							var update struct {
								Title  *string             `cbor:"1,keyasint,omitempty"`
								Status *model.TicketStatus `cbor:"2,keyasint,omitempty"`
							}
							if err := cbor.Unmarshal(*u.Value, &update); err != nil {
								_ = conn.sendWSError(qid, "Could not parse ticket update")
								continue
							}
							// Check access - team member or support team
							_, isTeamMember := conn.teams[ticket.TeamID]
							if !isTeamMember && !conn.isSupport {
								_ = conn.sendWSError(qid, "Not authorized")
								continue
							}
							oldStatus := ticket.Status
							if err := model.UpdateTicket(conn.ctx, conn.server.etcd, teamOrTicketID, update.Title, update.Status, false); err != nil {
								_ = conn.sendWSError(qid, fmt.Sprintf("Could not update ticket: %v", err))
							} else {
								_ = conn.sendAck(qid)
								if update.Status != nil && *update.Status != oldStatus {
									go func() {
										msg := shared.TicketStatusNotification(
											ticket.ID, ticket.Title,
											ticketStatusName(oldStatus), ticketStatusName(*update.Status),
										)
										if err := shared.SendNotification(msg); err != nil {
											log.Printf("Failed to send notification: %v", err)
										}
									}()
								}
							}
						} else {
							// This is a create request - teamOrTicketID is the team ID
							teamID := teamOrTicketID
							// Verify user is a member of the team
							_, isTeamMember := conn.teams[teamID]
							if !isTeamMember {
								_ = conn.sendWSError(qid, "Not a member of this team")
								continue
							}
							title := "New Support Ticket"
							if createReq.Title != nil {
								title = *createReq.Title
							}
							ticket, err := model.CreateTicket(conn.ctx, conn.server.etcd, teamID, conn.userID, title)
							if err != nil {
								_ = conn.sendWSError(qid, fmt.Sprintf("Could not create ticket: %v", err))
							} else {
								go shared.Announce(shared.TicketCreatedNotification(ticket.ID, ticket.Title, ticket.TeamID))
								// Add initial message if provided
								if createReq.Message != nil && *createReq.Message != "" {
									if err := conn.addTicketMessage(ticket.ID, false, *createReq.Message, nil); err != nil {
										_ = conn.sendWSError(qid, fmt.Sprintf("Could not add initial message: %v", err))
										continue
									}
								}
								_ = conn.sendAck(qid)
							}
						}
					} else {
						// Delete ticket - only support team can delete
						if !conn.isSupport {
							_ = conn.sendWSError(qid, "Only support team can delete tickets")
							continue
						}
						ticket, _, err := model.GetTicket(conn.ctx, conn.server.etcd, teamOrTicketID)
						if err != nil {
							_ = conn.sendWSError(qid, fmt.Sprintf("Could not get ticket: %v", err))
							continue
						}
						if ticket == nil {
							_ = conn.sendWSError(qid, "Ticket not found")
							continue
						}
						if err := model.DeleteTicket(conn.ctx, conn.server.etcd, teamOrTicketID); err != nil {
							_ = conn.sendWSError(qid, fmt.Sprintf("Could not delete ticket: %v", err))
						} else {
							go shared.Announce(shared.TicketDeletedNotification(ticket.ID, ticket.Title))
							_ = conn.sendAck(qid)
						}
					}
					continue
				}
				if len(parts) == 3 && parts[2] == "m" {
					// Add message: ["T", ticketID, "m"]
					ticketID, ok := parts[1].(uint64)
					if !ok {
						_ = conn.sendWSError(qid, "Could not parse ticket ID")
						continue
					}
					if u.Value == nil {
						_ = conn.sendWSError(qid, "Message content required")
						continue
					}
					// Value is an object with content and optional status
					var msg struct {
						Content string              `cbor:"1,keyasint"`
						Status  *model.TicketStatus `cbor:"2,keyasint,omitempty"`
					}
					if err := cbor.Unmarshal(*u.Value, &msg); err != nil {
						_ = conn.sendWSError(qid, "Could not parse message")
						continue
					}
					if msg.Content == "" {
						_ = conn.sendWSError(qid, "Empty message")
						continue
					}

					// Check access to ticket
					ticket, _, err := model.GetTicket(conn.ctx, conn.server.etcd, ticketID)
					if err != nil {
						_ = conn.sendWSError(qid, fmt.Sprintf("Could not get ticket: %v", err))
						continue
					}
					if ticket == nil {
						_ = conn.sendWSError(qid, "Ticket not found")
						continue
					}

					// Check access - team member or support team
					_, isTeamMember := conn.teams[ticket.TeamID]
					if !isTeamMember && !conn.isSupport {
						_ = conn.sendWSError(qid, "Not authorized")
						continue
					}

					oldStatus := ticket.Status
					if err := conn.addTicketMessage(ticketID, conn.isSupport, msg.Content, msg.Status); err != nil {
						_ = conn.sendWSError(qid, fmt.Sprintf("Could not add message: %v", err))
					} else {
						_ = conn.sendAck(qid)
						if msg.Status != nil && *msg.Status != oldStatus {
							go func() {
								notification := shared.TicketStatusNotification(
									ticket.ID, ticket.Title,
									ticketStatusName(oldStatus), ticketStatusName(*msg.Status),
								)
								if err := shared.SendNotification(notification); err != nil {
									log.Printf("Failed to send notification: %v", err)
								}
							}()
						}
					}
					continue
				}
			}
		}
		_ = conn.sendWSError(qid, fmt.Sprintf("Unknown mutation key %v", key))
	}
}

const maxCertFailures = 10

func (conn *connection) clearCertFailures(domain string) {
	for {
		domRecord, modRev, err := model.GetDomain(conn.ctx, conn.server.etcd, domain)
		if err != nil {
			log.Printf("Failed to get domain %s: %v", domain, err)
			return
		}
		if domRecord == nil || domRecord.Cert == nil {
			return
		}

		domRecord.Cert = nil

		ok, setErr := model.UpdateDomain(conn.ctx, conn.server.etcd, domRecord, modRev)
		if setErr != nil {
			log.Printf("Failed to update domain %s: %v", domain, setErr)
			return
		}
		if ok {
			return
		}
		// CAS failed, retry
	}
}

func (conn *connection) trackCertFailure(domain string, certErr error) {
	for {
		domRecord, modRev, err := model.GetDomain(conn.ctx, conn.server.etcd, domain)
		if err != nil {
			log.Printf("Failed to get domain %s: %v", domain, err)
			return
		}

		if domRecord == nil {
			log.Printf("Domain not found: %s", domain)
			return
		}

		if domRecord.Cert == nil {
			domRecord.Cert = &model.CertStatus{}
		}

		domRecord.Cert.Failures++
		domRecord.Cert.LastFail = time.Now()
		domRecord.Cert.LastErr = certErr.Error()

		if domRecord.Cert.Failures >= maxCertFailures && !domRecord.Cert.Paused {
			domRecord.Cert.Paused = true
			log.Printf("Pausing cert issuance for %s after %d failures", domain, domRecord.Cert.Failures)

			msg := shared.CertPausedNotification(domain, domRecord.Cert.Failures, domRecord.Cert.LastErr)
			if notifyErr := shared.SendNotification(msg); notifyErr != nil {
				log.Printf("Failed to send notification: %v", notifyErr)
			}
		}

		ok, setErr := model.UpdateDomain(conn.ctx, conn.server.etcd, domRecord, modRev)
		if setErr != nil {
			log.Printf("Failed to update domain %s: %v", domain, setErr)
			return
		}
		if ok {
			return
		}
		// CAS failed, retry
	}
}

func (s server) serveUnpause(w http.ResponseWriter, r *http.Request) {
	domain := strings.TrimPrefix(r.URL.Path, "/api/unpause/")
	if domain == "" {
		http.Error(w, "missing domain", http.StatusBadRequest)
		return
	}

	for {
		domRecord, modRev, err := model.GetDomain(r.Context(), s.etcd, domain)
		if err != nil {
			http.Error(w, fmt.Sprintf("failed to get domain: %v", err), http.StatusInternalServerError)
			return
		}
		if domRecord == nil {
			http.Error(w, "domain not found", http.StatusNotFound)
			return
		}
		if domRecord.Cert == nil || !domRecord.Cert.Paused {
			fmt.Fprintf(w, "Certificate issuance for %s is not paused\n", domain)
			return
		}

		domRecord.Cert = nil

		ok, err := model.UpdateDomain(r.Context(), s.etcd, domRecord, modRev)
		if err != nil {
			http.Error(w, fmt.Sprintf("failed to update domain: %v", err), http.StatusInternalServerError)
			return
		}
		if ok {
			break
		}
		// CAS failed, retry
	}

	fmt.Fprintf(w, "Certificate issuance for %s has been unpaused\n", domain)
}

func (s server) serveWebAuthnChallenge(w http.ResponseWriter, r *http.Request) {
	var rnd [32]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		internalError(w, err)
		return
	}
	payload := base64.RawURLEncoding.EncodeToString(rnd[:])
	if err := model.CreateChallenge(r.Context(), s.etcd, payload, &model.Challenge{
		Payload: payload,
	}); err != nil {
		internalError(w, err)
	}
	if _, err := w.Write(rnd[:]); err != nil {
		log.Printf("Error writing challenge: %v", err)
	}
}

func (s server) serveSignout(w http.ResponseWriter, r *http.Request, sessionHash protocol.Hash) {
	if sessionHash == (protocol.Hash{}) {
		return
	}
	if err := model.DeleteSession(r.Context(), s.etcd, sessionHash); err != nil {
		internalError(w, err)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "xmit",
		Domain:   r.Host,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}

func (s server) serveDomainStatus(w http.ResponseWriter, r *http.Request, sessionHash protocol.Hash) {
	writeStatus := func(status string) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(status))
	}

	domain := r.URL.Query().Get("domain")
	if domain == "" {
		http.Error(w, "domain parameter is required", http.StatusBadRequest)
		return
	}

	existingDomain, _, err := model.GetDomain(r.Context(), s.etcd, domain)
	if err != nil {
		internalError(w, err)
		return
	}

	if existingDomain == nil {
		writeStatus("Available")
		return
	}

	if sessionHash == (protocol.Hash{}) {
		writeStatus("Taken")
		return
	}

	session, _, err := model.GetSession(r.Context(), s.etcd, sessionHash)
	if err != nil {
		internalError(w, err)
		return
	}
	if session == nil {
		writeStatus("Taken")
		return
	}

	site, _, err := model.GetSite(r.Context(), s.etcd, existingDomain.SiteID)
	if err != nil {
		internalError(w, err)
		return
	}
	if site == nil {
		writeStatus("Taken")
		return
	}

	user, _, err := model.GetUser(r.Context(), s.etcd, session.UserID)
	if err != nil {
		internalError(w, err)
		return
	}
	if user == nil {
		writeStatus("Taken")
		return
	}

	if _, ok := user.Teams[site.TeamID]; ok {
		writeStatus("AlreadyPresent")
		return
	}

	writeStatus("Taken")
}

type AnalyticsFilter struct {
	Column string   `cbor:"1,keyasint"`
	In     []string `cbor:"2,keyasint,omitempty"`
	NotIn  []string `cbor:"3,keyasint,omitempty"`
}

type AnalyticsRequest struct {
	SiteIDs     []uint64          `cbor:"1,keyasint"`
	Start       time.Time         `cbor:"2,keyasint"`
	End         time.Time         `cbor:"3,keyasint"`
	Granularity string            `cbor:"4,keyasint"` // "hour", "day", "month"
	Filters     []AnalyticsFilter `cbor:"5,keyasint,omitempty"`
	GroupBy     []string          `cbor:"6,keyasint,omitempty"`
	Limit       uint64            `cbor:"7,keyasint,omitempty"`
	MinCount    uint64            `cbor:"8,keyasint,omitempty"`
	Metric      string            `cbor:"9,keyasint,omitempty"` // "hits" (default) or "bytes"
}

type AnalyticsBucket struct {
	Time   time.Time `cbor:"1,keyasint,omitempty"`
	Groups []uint64  `cbor:"2,keyasint,omitempty"` // Indices into Strings table
	Count  uint64    `cbor:"3,keyasint"`
}

type AnalyticsResponse struct {
	GroupKeys []string          `cbor:"1,keyasint,omitempty"`
	Buckets   []AnalyticsBucket `cbor:"2,keyasint"`
	Strings   []string          `cbor:"3,keyasint,omitempty"` // String interning table
	Start     time.Time         `cbor:"4,keyasint,omitempty"` // Rounded start time for bucket generation
	End       time.Time         `cbor:"5,keyasint,omitempty"` // Rounded end time for bucket generation
}

var allowedColumns = map[string]bool{
	"site":          true,
	"domain":        true,
	"path":          true,
	"type":          true,
	"status":        true,
	"content_type":  true,
	"referer":       true,
	"response_size": true,
}

var allowedGroupBy = map[string]bool{
	"site":         true,
	"domain":       true,
	"path":         true,
	"type":         true,
	"status":       true,
	"content_type": true,
	"referer":      true,
}

func (s server) serveAnalytics(w http.ResponseWriter, r *http.Request, sessionHash protocol.Hash) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.clickhouse == nil {
		http.Error(w, "analytics unavailable", http.StatusServiceUnavailable)
		return
	}

	// Verify session
	if sessionHash == (protocol.Hash{}) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	session, _, err := model.GetSession(r.Context(), s.etcd, sessionHash)
	if err != nil {
		internalError(w, err)
		return
	}
	if session == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	// Parse request
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		http.Error(w, "failed to read body", http.StatusBadRequest)
		return
	}

	var req AnalyticsRequest
	if err := cbor.Unmarshal(body, &req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	// Validate site IDs
	if len(req.SiteIDs) == 0 {
		http.Error(w, "at least one site ID required", http.StatusBadRequest)
		return
	}

	user, _, err := model.GetUser(r.Context(), s.etcd, session.UserID)
	if err != nil {
		internalError(w, err)
		return
	}
	if user == nil {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}

	// Verify user has access to all sites
	for _, siteID := range req.SiteIDs {
		site, _, err := model.GetSite(r.Context(), s.etcd, siteID)
		if err != nil {
			internalError(w, err)
			return
		}
		if site == nil {
			http.Error(w, fmt.Sprintf("site %d not found", siteID), http.StatusNotFound)
			return
		}
		if _, ok := user.Teams[site.TeamID]; !ok {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
	}

	// Validate time range
	now := time.Now()
	maxRange := 90 * 24 * time.Hour
	if req.End.After(now) {
		req.End = now
	}
	if req.Start.After(req.End) {
		http.Error(w, "start must be before end", http.StatusBadRequest)
		return
	}
	if req.End.Sub(req.Start) > maxRange {
		http.Error(w, "time range exceeds 90 days", http.StatusBadRequest)
		return
	}

	// Validate granularity and round times to boundaries
	// Truncate start time down, ceil end time up (to include partial buckets)
	var truncFunc string
	switch req.Granularity {
	case "hour":
		truncFunc = "toStartOfHour(time)"
		req.Start = req.Start.Truncate(time.Hour)
		endTrunc := req.End.Truncate(time.Hour)
		if endTrunc.Before(req.End) {
			req.End = endTrunc.Add(time.Hour)
		} else {
			req.End = endTrunc
		}
	case "day":
		truncFunc = "toStartOfDay(time)"
		req.Start = req.Start.Truncate(24 * time.Hour)
		endTrunc := req.End.Truncate(24 * time.Hour)
		if endTrunc.Before(req.End) {
			req.End = endTrunc.Add(24 * time.Hour)
		} else {
			req.End = endTrunc
		}
	case "month":
		truncFunc = "toStartOfMonth(time)"
		req.Start = time.Date(req.Start.Year(), req.Start.Month(), 1, 0, 0, 0, 0, time.UTC)
		endTrunc := time.Date(req.End.Year(), req.End.Month(), 1, 0, 0, 0, 0, time.UTC)
		if endTrunc.Before(req.End) {
			req.End = time.Date(req.End.Year(), req.End.Month()+1, 1, 0, 0, 0, 0, time.UTC)
		} else {
			req.End = endTrunc
		}
	case "", "none":
		truncFunc = ""
	default:
		http.Error(w, "invalid granularity, must be hour, day, month, or none", http.StatusBadRequest)
		return
	}

	// Validate filters and group by columns
	for _, f := range req.Filters {
		if !allowedColumns[f.Column] {
			http.Error(w, fmt.Sprintf("invalid filter column: %s", f.Column), http.StatusBadRequest)
			return
		}
	}
	for _, g := range req.GroupBy {
		if !allowedGroupBy[g] {
			http.Error(w, fmt.Sprintf("invalid group by column: %s", g), http.StatusBadRequest)
			return
		}
	}

	// Set default limit
	if req.Limit == 0 || req.Limit > 10000 {
		req.Limit = 10000
	}

	// Determine aggregation function based on metric
	var aggFunc string
	switch req.Metric {
	case "bytes":
		aggFunc = "sum(response_size)"
	default:
		aggFunc = "count()"
	}

	// Build query
	var query strings.Builder
	query.WriteString("SELECT ")

	if truncFunc != "" {
		query.WriteString(truncFunc)
		query.WriteString(" AS bucket")
		if len(req.GroupBy) > 0 {
			query.WriteString(", ")
		}
	}

	for i, g := range req.GroupBy {
		if i > 0 {
			query.WriteString(", ")
		}
		query.WriteString(g)
	}

	if truncFunc != "" || len(req.GroupBy) > 0 {
		query.WriteString(", ")
	}
	query.WriteString(aggFunc)
	query.WriteString(" AS count FROM http_requests WHERE site IN (?) AND time >= ? AND time < ?")

	args := []interface{}{req.SiteIDs, req.Start, req.End}

	for _, f := range req.Filters {
		if len(f.In) > 0 {
			query.WriteString(fmt.Sprintf(" AND %s IN (?)", f.Column))
			args = append(args, f.In)
		}
		if len(f.NotIn) > 0 {
			query.WriteString(fmt.Sprintf(" AND %s NOT IN (?)", f.Column))
			args = append(args, f.NotIn)
		}
	}

	if truncFunc != "" || len(req.GroupBy) > 0 {
		query.WriteString(" GROUP BY ")
		if truncFunc != "" {
			query.WriteString("bucket")
			if len(req.GroupBy) > 0 {
				query.WriteString(", ")
			}
		}
		for i, g := range req.GroupBy {
			if i > 0 {
				query.WriteString(", ")
			}
			query.WriteString(g)
		}
	}

	if req.MinCount > 0 {
		query.WriteString(fmt.Sprintf(" HAVING count >= %d", req.MinCount))
	}

	if truncFunc != "" {
		query.WriteString(" ORDER BY bucket, count DESC")
	} else {
		query.WriteString(" ORDER BY count DESC")
	}
	query.WriteString(fmt.Sprintf(" LIMIT %d", req.Limit))

	// Execute query
	rows, err := s.clickhouse.Query(r.Context(), query.String(), args...)
	if err != nil {
		log.Printf("ClickHouse query error: %v", err)
		http.Error(w, fmt.Sprintf("query failed: %v", err), http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var buckets []AnalyticsBucket
	stringTable := make(map[string]uint64)
	var internedStrings []string

	intern := func(s string) uint64 {
		// Ensure valid UTF-8 for CBOR text string encoding
		s = strings.ToValidUTF8(s, "\uFFFD")
		if idx, ok := stringTable[s]; ok {
			return idx
		}
		idx := uint64(len(internedStrings))
		stringTable[s] = idx
		internedStrings = append(internedStrings, s)
		return idx
	}

	for rows.Next() {
		var bucket AnalyticsBucket

		// Build scan targets based on time bucketing and group by columns
		var scanTargets []interface{}
		if truncFunc != "" {
			scanTargets = append(scanTargets, &bucket.Time)
		}
		groupValues := make([]interface{}, len(req.GroupBy))
		for i, col := range req.GroupBy {
			switch col {
			case "site":
				groupValues[i] = new(uint64)
			case "status":
				groupValues[i] = new(uint16)
			default:
				groupValues[i] = new(string)
			}
			scanTargets = append(scanTargets, groupValues[i])
		}
		scanTargets = append(scanTargets, &bucket.Count)

		if err := rows.Scan(scanTargets...); err != nil {
			log.Printf("ClickHouse scan error: %v", err)
			http.Error(w, fmt.Sprintf("scan failed: %v", err), http.StatusInternalServerError)
			return
		}

		if len(groupValues) > 0 {
			bucket.Groups = make([]uint64, len(groupValues))
			for i, v := range groupValues {
				var s string
				switch ptr := v.(type) {
				case *uint64:
					s = strconv.FormatUint(*ptr, 10)
				case *uint16:
					s = strconv.FormatUint(uint64(*ptr), 10)
				case *string:
					s = *ptr
				}
				bucket.Groups[i] = intern(s)
			}
		}

		buckets = append(buckets, bucket)
	}

	if err := rows.Err(); err != nil {
		log.Printf("ClickHouse rows error: %v", err)
		http.Error(w, fmt.Sprintf("rows iteration failed: %v", err), http.StatusInternalServerError)
		return
	}

	resp := AnalyticsResponse{
		GroupKeys: req.GroupBy,
		Buckets:   buckets,
		Strings:   internedStrings,
		Start:     req.Start,
		End:       req.End,
	}
	respBytes, err := encoding.Mode.Marshal(resp)
	if err != nil {
		internalError(w, err)
		return
	}

	writeCBOR(w, r, respBytes)
}

// Ticket content API - retrieves message content from S3 given message refs from etcd

type TicketContentRequest struct {
	TicketID uint64 `cbor:"1,keyasint"`
	AfterID  uint64 `cbor:"2,keyasint,omitempty"` // Get messages after this ID
}

type TicketContentResponse struct {
	Messages []model.TicketMessage `cbor:"1,keyasint,omitempty"`
}

func (s server) serveTicketContent(w http.ResponseWriter, r *http.Request, sessionHash protocol.Hash) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Verify session
	if sessionHash == (protocol.Hash{}) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	session, _, err := model.GetSession(r.Context(), s.etcd, sessionHash)
	if err != nil {
		internalError(w, err)
		return
	}
	if session == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		http.Error(w, "failed to read body", http.StatusBadRequest)
		return
	}

	var req TicketContentRequest
	if err := cbor.Unmarshal(body, &req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	// Check access to ticket
	ticket, _, err := model.GetTicket(r.Context(), s.etcd, req.TicketID)
	if err != nil {
		internalError(w, err)
		return
	}
	if ticket == nil {
		http.Error(w, "ticket not found", http.StatusNotFound)
		return
	}

	// Check access - team member or support team
	user, _, err := model.GetUser(r.Context(), s.etcd, session.UserID)
	if err != nil {
		internalError(w, err)
		return
	}
	if user == nil {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}
	_, isTeamMember := user.Teams[ticket.TeamID]
	_, isSupport := user.Teams[shared.SupportTeam]
	if shared.SupportTeam == 0 {
		isSupport = false
	}
	if !isTeamMember && !isSupport {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	// Get message refs from etcd
	refs, err := model.GetTicketMessageRefs(r.Context(), s.etcd, req.TicketID)
	if err != nil {
		internalError(w, err)
		return
	}

	// Filter refs to only those after AfterID
	var toFetch []model.TicketMessageRef
	for _, ref := range refs {
		if ref.ID > req.AfterID {
			toFetch = append(toFetch, ref)
		}
	}

	if len(toFetch) == 0 {
		resp := TicketContentResponse{Messages: nil}
		respBytes, err := encoding.Mode.Marshal(resp)
		if err != nil {
			internalError(w, err)
			return
		}
		writeCBOR(w, r, respBytes)
		return
	}

	// Fetch content in parallel
	type fetchResult struct {
		idx     int
		message model.TicketMessage
		err     error
	}

	resultCh := make(chan fetchResult, len(toFetch))

	for i, ref := range toFetch {
		go func(idx int, ref model.TicketMessageRef) {
			contentKey := fmt.Sprintf("m/%s", base64.RawURLEncoding.EncodeToString(ref.ContentHash[:]))
			contentBytes, err := s.store.Get(r.Context(), contentKey, true)
			if err != nil {
				resultCh <- fetchResult{idx: idx, err: err}
				return
			}
			// Decode CBOR object with Message field
			var messageObj struct {
				Content string `cbor:"1,keyasint"`
			}
			if err := cbor.Unmarshal(contentBytes, &messageObj); err != nil {
				resultCh <- fetchResult{idx: idx, err: fmt.Errorf("could not unmarshal message: %v", err)}
				return
			}
			resultCh <- fetchResult{
				idx: idx,
				message: model.TicketMessage{
					ID:        ref.ID,
					TicketID:  ref.TicketID,
					UserID:    ref.UserID,
					IsAdmin:   ref.IsAdmin,
					Content:   messageObj.Content,
					CreatedAt: ref.CreatedAt,
				},
			}
		}(i, ref)
	}

	// Collect results maintaining order
	results := make([]model.TicketMessage, len(toFetch))
	hasResult := make([]bool, len(toFetch))
	for range toFetch {
		result := <-resultCh
		if result.err != nil {
			log.Printf("Failed to get message content: %v", result.err)
			continue
		}
		results[result.idx] = result.message
		hasResult[result.idx] = true
	}

	// Build final message list (excluding failed fetches)
	var messages []model.TicketMessage
	for i, msg := range results {
		if hasResult[i] {
			messages = append(messages, msg)
		}
	}

	resp := TicketContentResponse{Messages: messages}
	respBytes, err := encoding.Mode.Marshal(resp)
	if err != nil {
		internalError(w, err)
		return
	}
	writeCBOR(w, r, respBytes)
}
