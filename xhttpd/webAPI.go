package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"github.com/fxamacker/cbor/v2"
	"github.com/redis/go-redis/v9"
	"github.com/xmit-co/xmit.co/auth"
	"github.com/xmit-co/xmit.co/etcd"
	"github.com/xmit-co/xmit.co/model"
	"github.com/xmit-co/xmit.co/shared"
	"go.opentelemetry.io/otel"
	"io"
	"log"
	"net/http"
	"nhooyr.io/websocket"
	"strings"
)

var (
	wsTracer  = otel.Tracer("ws")
	cliTracer = otel.Tracer("cli")
)

type sessionState struct {
	subs        map[string]struct{}
	psubs       map[string]struct{}
	transferred map[string][]byte
}

type connection struct {
	server    *server
	ws        *websocket.Conn
	ctx       context.Context
	sessionID []byte
	ps        *redis.PubSub
	state     sessionState
}

func (s server) createConnection(ctx context.Context, ws *websocket.Conn, id []byte) *connection {
	ps := s.redis.Subscribe(ctx)
	return &connection{
		server:    &s,
		ctx:       ctx,
		ws:        ws,
		sessionID: id,
		ps:        ps,
		state: sessionState{
			subs:        make(map[string]struct{}),
			psubs:       make(map[string]struct{}),
			transferred: make(map[string][]byte),
		},
	}
}

func (c connection) handleUpdate(path string, value *[]byte) {
	if strings.HasPrefix(path, "/S/") {
		if err := c.send(&WSMessage{
			Loaded: true,
			Updates: []Update{
				{Key: "S", Value: value},
			},
		}); err != nil {
			log.Printf("Error sending initial state: %v", err)
			_ = c.ws.Close(websocket.StatusInternalError, err.Error())
		}
	}
}

type Update struct {
	_     struct{} `cbor:",toarray"`
	Key   interface{}
	Value *[]byte
}

type WSMessage struct {
	Loaded  bool      `cbor:"1,keyasint,omitempty"` // Connection fully initialized (eg initial state sent). Send it once.
	Updates []Update  `cbor:"2,keyasint,omitempty"`
	Errors  []WSError `cbor:"3,keyasint,omitempty"`
}

type WSError struct {
	Message string `cbor:"1,keyasint"`
}

func (s server) serveWebAPI(w http.ResponseWriter, r *http.Request) {
	var sessionID []byte
	if sessionCookie, err := r.Cookie("s"); err == nil {
		sessionID, err = base64.RawURLEncoding.DecodeString(sessionCookie.Value)
		if err != nil {
			log.Printf("Could not decode session: %v", err)
		}
	}
	switch r.URL.Path {
	case "/api/web/authn/challenge":
		s.serveWebAuthnChallenge(w, r)
	case "/api/web/authn/enroll":
		s.serveEnrollment(w, r, sessionID)
	case "/api/web/authn/signin":
		s.serveSignin(w, r, sessionID)
	case "/api/web/authn/signout":
		s.serveSignout(w, r, sessionID)
	case "/api/web/socket":
		s.serveWS(w, r, sessionID)
	default:
		http.NotFound(w, r)
	}
}

func (c connection) send(m *WSMessage) error {
	b, err := cbor.Marshal(m)
	if err != nil {
		return fmt.Errorf("could not marshal message: %w", err)
	}
	return c.ws.Write(c.ctx, websocket.MessageBinary, b)
}

func (c connection) sendWSError(message string) error {
	return c.send(&WSMessage{
		Errors: []WSError{{Message: message}},
	})
}

func (s server) serveWS(w http.ResponseWriter, r *http.Request, sessionID []byte) {
	ctx, span := wsTracer.Start(r.Context(), "ws")
	defer span.End()

	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		CompressionMode: websocket.CompressionContextTakeover,
		OriginPatterns: []string{
			shared.OurDomain,
			"*.0." + shared.OurDomain,
		},
	})
	if err != nil {
		internalError(w, err)
		return
	}
	defer func() {
		_ = c.Close(websocket.StatusNormalClosure, "bye")
	}()

	connection := s.createConnection(ctx, c, sessionID)
	startedCh := make(chan struct{})
	go s.synchronizeConnection(ctx, c, connection, startedCh)
	<-startedCh

	for {
		t, b, err := c.Read(ctx)
		if err != nil {
			if websocket.CloseStatus(err) != -1 {
				return
			}
			log.Printf("Error reading from websocket: %v", err)
			return
		}
		if t == websocket.MessageText {
			if err = connection.sendWSError("expected binary message"); err != nil {
				log.Printf("Error sending error: %v", err)
				return
			}
		}
		var m WSMessage
		if err := cbor.Unmarshal(b, &m); err != nil {
			if err = connection.sendWSError("couldn't parse message"); err != nil {
				log.Printf("Error sending error: %v", err)
				return
			}
		}
		if m.Errors != nil {
			for _, e := range m.Errors {
				log.Printf("Error from client: %v", e.Message)
			}
		}
		if len(m.Updates) > 0 {
			connection.handleClientUpdates(m.Updates)
		}
	}
}

func (s server) serveEnrollment(w http.ResponseWriter, r *http.Request, sessionID []byte) {
	bytes, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var e model.Enrollment
	if err := cbor.Unmarshal(bytes, &e); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	session, err := model.GetSession(r.Context(), s.etcd, sessionID)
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
		}
		sessionID = make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, sessionID[:]); err != nil {
			internalError(w, err)
			return
		}
		session = &model.Session{
			UserID: userID,
		}
		if err := model.UpsertSession(r.Context(), s.etcd, sessionID, session); err != nil {
			internalError(w, err)
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     "s",
			Value:    base64.RawURLEncoding.EncodeToString(sessionID),
			Domain:   r.Host,
			Path:     "/",
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
		})
	}
	if err := model.InsertEnrollment(r.Context(), s.etcd, session.UserID, sessionID, e); err != nil {
		internalError(w, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s server) serveSignin(w http.ResponseWriter, r *http.Request, sessionID []byte) {
	bytes, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var signIn model.Signin
	if err = cbor.Unmarshal(bytes, &signIn); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	session, err := model.GetSession(r.Context(), s.etcd, sessionID)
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
	sessionID = make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, sessionID[:]); err != nil {
		internalError(w, err)
		return
	}
	session = &model.Session{
		UserID: userID,
	}
	if err := model.UpsertSession(r.Context(), s.etcd, sessionID, session); err != nil {
		internalError(w, err)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "s",
		Value:    base64.RawURLEncoding.EncodeToString(sessionID),
		Domain:   r.Host,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	w.WriteHeader(http.StatusOK)
}

func (s server) synchronizeConnection(ctx context.Context, c *websocket.Conn, connection *connection, startedCh chan<- struct{}) {
	// FIXME
	// Traverse connection->user->teams->{users,sites->{uploads,launches}}, (un)subscribing as needed
	// Watch: redis SUB("/u/1") PSUB("/u/1/*")
	// For now:
	// expose the session as 'session' key

	sessionKey := fmt.Sprintf("/S/%s", base64.RawURLEncoding.EncodeToString(connection.sessionID))
	err := connection.ps.Subscribe(ctx, sessionKey)
	if err != nil {
		log.Printf("Error subscribing to session: %v", err)
		_ = c.Close(websocket.StatusInternalError, err.Error())
	}

	session, err := model.GetSession(ctx, s.etcd, connection.sessionID)
	if err != nil {
		log.Printf("Error getting session: %v", err)
		_ = c.Close(websocket.StatusInternalError, err.Error())
	}

	sessionB, err := cbor.Marshal(session)
	if err != nil {
		log.Printf("Error marshaling session: %v", err)
		_ = c.Close(websocket.StatusInternalError, err.Error())
	}
	connection.handleUpdate(sessionKey, &sessionB)

	startedCh <- struct{}{}
	for msg := range connection.ps.Channel() {
		var value model.RedisValue
		if err = cbor.Unmarshal([]byte(msg.Payload), &value); err != nil {
			log.Printf("Error unmarshaling message: %v", err)
			_ = c.Close(websocket.StatusInternalError, err.Error())
		}
		connection.handleUpdate(msg.Channel, value)

		log.Printf("Would have propagated a change to %s (%s)", msg.Channel, msg.Payload)
	}
}

func (c connection) handleClientUpdates(updates []Update) {
	for _, u := range updates {
		switch u.Key {
		case "j":
			switch u.Value {
			case nil:
				// create a team
				_ = c.sendWSError("No team creation yet")
				continue
			default:
				// join a team
				var inviteCode string
				if err := cbor.Unmarshal(*u.Value, &inviteCode); err != nil {
					_ = c.sendWSError("Could not parse invite code")
				} else {
					_ = c.sendWSError(fmt.Sprintf("Could not find invite code %s", inviteCode))
				}
				continue
			}
		default:
			if parts, ok := u.Key.([]interface{}); ok {
				if len(parts) > 1 {
					switch parts[0] {
					case "u":
						// user
						if uid, ok := parts[1].(uint64); ok {
							_ = c.sendWSError(fmt.Sprintf("Mutation for user #%d (%v) not available yet", uid, parts))
							continue
						}
					}
				}
			}
		}
		_ = c.sendWSError(fmt.Sprintf("Unknown mutation key %v", u.Key))
	}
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

func (s server) serveSignout(w http.ResponseWriter, r *http.Request, sessionID []byte) {
	if len(sessionID) == 0 {
		return
	}
	if err := model.DeleteSession(r.Context(), s.etcd, sessionID); err != nil {
		internalError(w, err)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "s",
		Domain:   r.Host,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}
