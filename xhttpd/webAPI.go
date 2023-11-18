package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"github.com/fxamacker/cbor/v2"
	"github.com/redis/go-redis/v9"
	"github.com/xmit-co/xmit.co/model"
	"github.com/xmit-co/xmit.co/shared"
	"log"
	"net/http"
	"nhooyr.io/websocket"
	"strings"
)

type sessionState struct {
	subs        map[string]struct{}
	psubs       map[string]struct{}
	transferred map[string][]byte
}

type session struct {
	ps        *redis.PubSub
	sessionID []byte
	state     sessionState
}

type WSMessage struct {
	Loaded  bool               `cbor:"1,keyasint,omitempty"` // Connection fully initialized (eg initial state sent). Send it once.
	Updates map[string]*[]byte `cbor:"2,keyasint,omitempty"`
	Errors  []WSError          `cbor:"3,keyasint,omitempty"`
}

type WSError struct {
	Message string `cbor:"1,keyasint"`
}

func (s server) serveWebAPI(w http.ResponseWriter, r *http.Request, sessionID []byte) {
	switch r.URL.Path {
	case "/api/web/authn/challenge":
		s.serveWebAPIAuthnChallenge(w, r, sessionID)
	case "/api/web/socket":
		s.serveWS(w, r, sessionID)
	default:
		http.NotFound(w, r)
	}
}

func send(ctx context.Context, c *websocket.Conn, m *WSMessage) error {
	b, err := cbor.Marshal(m)
	if err != nil {
		return fmt.Errorf("could not marshal message: %w", err)
	}
	return c.Write(ctx, websocket.MessageBinary, b)
}

func sendWSError(ctx context.Context, c *websocket.Conn, message string) error {
	return send(ctx, c, &WSMessage{
		Errors: []WSError{{Message: message}},
	})
}

func (s server) serveWS(w http.ResponseWriter, r *http.Request, sessionID []byte) {
	ctx := r.Context()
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

	go s.synchronizeSession(ctx, c, sessionID)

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
			if err = sendWSError(ctx, c, "expected binary message"); err != nil {
				log.Printf("Error sending error: %v", err)
				return
			}
		}
		var m WSMessage
		if err := cbor.Unmarshal(b, &m); err != nil {
			if err = sendWSError(ctx, c, "couldn't parse message"); err != nil {
				log.Printf("Error sending error: %v", err)
				return
			}
		}
		if m.Errors != nil {
			for _, e := range m.Errors {
				log.Printf("Error from client: %v", e.Message)
			}
		}
	}
}

func follow(key string, value []byte, keys map[string]struct{}, prefixes map[string]struct{}) error {
	keys[key] = struct{}{}
	if strings.HasPrefix(key, "/t/") {
		var t model.Team
		if err := cbor.Unmarshal(value, &t); err != nil {
			return fmt.Errorf("couldn't unmarshal team: %w", err)
		}
		for siteID := range t.Sites {
			keys[fmt.Sprintf("/s/%d", siteID)] = struct{}{}
			prefixes[fmt.Sprintf("/s/%d/", siteID)] = struct{}{}
		}
		for userID := range t.Users {
			keys[fmt.Sprintf("/u/%d", userID)] = struct{}{}
		}
	}
	return nil
}

func (s server) synchronizeSession(ctx context.Context, c *websocket.Conn, sessionID []byte) {
	// FIXME
	// Traverse session->user->teams->{sites->{uploads,launches}}, (un)subscribing as needed
}

func (s server) serveWebAPIAuthnChallenge(w http.ResponseWriter, r *http.Request, sessionID []byte) {
	var rnd [32]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		internalError(w, err)
		return
	}
	payload := base64.RawURLEncoding.EncodeToString(rnd[:])
	model.CreateChallenge(r.Context(), s.etcd, payload, &model.Challenge{
		SessionID: sessionID,
		Payload:   payload,
	})
	if _, err := w.Write(rnd[:]); err != nil {
		log.Printf("Error writing challenge: %v", err)
	}
}
