package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"github.com/fxamacker/cbor/v2"
	"github.com/redis/go-redis/v9"
	"github.com/xmit-co/xmit.co/auth"
	"github.com/xmit-co/xmit.co/etcd"
	"github.com/xmit-co/xmit.co/model"
	"github.com/xmit-co/xmit.co/shared"
	"github.com/xmit-co/xmit/protocol"
	"go.opentelemetry.io/otel"
	"io"
	"log"
	"net/http"
	"nhooyr.io/websocket"
	"strconv"
	"strings"
)

var (
	wsTracer  = otel.Tracer("ws")
	cliTracer = otel.Tracer("cli")
)

type teamState struct {
	users    map[uint64]struct{}
	refCount uint64
	team     model.Team
}

type userState struct {
	teams map[uint64]struct{}

	// This only used when we are switching to a user as active
	user model.User

	activeUserRefCount uint64
	teamRefCount       uint64
}

type sessionState struct {
	// This could be an id instead of a pointer
	activeUser *uint64

	model model.Session
}

type nodesUpdated struct {
	users    map[uint64]struct{}
	teams    map[uint64]struct{}
	sessions map[string]struct{}
}

type connection struct {
	server        *server
	ws            *websocket.Conn
	ctx           context.Context
	sessionID     []byte
	ps            *redis.PubSub
	nodesUpdated  *nodesUpdated
	userStates    map[uint64]*userState
	sessionStates map[string]*sessionState
	teamStates    map[uint64]*teamState
}

func (s server) createConnection(ctx context.Context, ws *websocket.Conn, id []byte) *connection {
	ps := s.redis.Subscribe(ctx)
	nodesUpdated := &nodesUpdated{
		users:    make(map[uint64]struct{}),
		teams:    make(map[uint64]struct{}),
		sessions: make(map[string]struct{}),
	}
	return &connection{
		server:        &s,
		ctx:           ctx,
		ws:            ws,
		sessionID:     id,
		ps:            ps,
		nodesUpdated:  nodesUpdated,
		sessionStates: make(map[string]*sessionState),
		userStates:    make(map[uint64]*userState),
		teamStates:    make(map[uint64]*teamState),
	}
}

func (c connection) getOrCreateSession(id []byte) {
	stringID := base64.RawURLEncoding.EncodeToString(id)
	if _, exists := c.sessionStates[stringID]; !exists {
		sessionKey := fmt.Sprintf("/S/%s", stringID)
		err := c.ps.Subscribe(c.ctx, sessionKey)
		if err != nil {
			log.Printf("Error subscribing to session: %v", err)
			_ = c.ws.Close(websocket.StatusInternalError, err.Error())
		}

		c.sessionStates[stringID] = &sessionState{
			activeUser: nil,
		}

		session, err := model.GetSession(c.ctx, c.server.etcd, id)
		if err != nil {
			log.Printf("Error getting session: %v", err)
			_ = c.ws.Close(websocket.StatusInternalError, err.Error())
		}
		c.updateSession(stringID, session)
	}
}

func (c connection) updateSession(id string, session *model.Session) {
	if session == nil {
		c.deleteSession(id)
		return
	}

	if sessionState, exists := c.sessionStates[id]; exists {
		c.nodesUpdated.sessions[id] = struct{}{}
		sessionState.model = *session
		// Remove old active user if it exists
		if sessionState.activeUser != nil && session.UserID != *sessionState.activeUser {
			c.decrementActiveUserRef(*sessionState.activeUser)
			sessionState.activeUser = nil
		}

		// Set as active user if we removed the old one or it doesn't exist
		if sessionState.activeUser == nil {
			c.getOrCreateUser(session.UserID, false, true)
			sessionState.activeUser = &session.UserID
		}
	}
}

func (c connection) deleteSession(id string) {
	if sessionState, exists := c.sessionStates[id]; exists {
		c.nodesUpdated.sessions[id] = struct{}{}
		if sessionState.activeUser != nil {
			c.decrementActiveUserRef(*sessionState.activeUser)
			sessionState.activeUser = nil
		}

		sessionKey := fmt.Sprintf("/S/%s", id)
		err := c.ps.Unsubscribe(c.ctx, sessionKey)
		if err != nil {
			log.Printf("Error subscribing to session: %v", err)
			_ = c.ws.Close(websocket.StatusInternalError, err.Error())
		}

		delete(c.sessionStates, id)
	}
}

func (c connection) getOrCreateUser(id uint64, incrementTeamRefCount bool, incrementActiveUser bool) {
	if _, exists := c.userStates[id]; !exists {
		c.nodesUpdated.users[id] = struct{}{}
		userKey := fmt.Sprintf("/u/%d", id)
		err := c.ps.Subscribe(c.ctx, userKey)
		if err != nil {
			log.Printf("Error subscribing to user: %v", err)
			_ = c.ws.Close(websocket.StatusInternalError, err.Error())
		}

		userState := &userState{
			teams:              make(map[uint64]struct{}),
			activeUserRefCount: 0,
			teamRefCount:       0,
		}

		if incrementTeamRefCount {
			userState.teamRefCount += 1
		}
		if incrementActiveUser {
			userState.activeUserRefCount += 1
		}

		c.userStates[id] = userState

		user, _, err := model.GetUser(c.ctx, c.server.etcd, id)
		if err != nil {
			log.Printf("Error getting user: %v", err)
			_ = c.ws.Close(websocket.StatusInternalError, err.Error())
		}

		c.updateUser(id, user)
	}
}

func (c connection) updateTeamSubscriptionStates(userState *userState) {
	var desiredTeams = make(map[uint64]struct{})
	// If active we use the teams for associated user model as desired state
	if userState.activeUserRefCount > 0 {
		desiredTeams = userState.user.Teams
	}

	for teamId := range desiredTeams {
		if _, exists := userState.teams[teamId]; !exists {
			c.getTeamAndIncrementRef(teamId)
			userState.teams[teamId] = struct{}{}
		}
	}

	for teamId := range userState.teams {
		if _, exists := desiredTeams[teamId]; !exists {
			c.decrementRefForTeam(teamId)
			// We can concurrently delete from the map in golang https://go.dev/ref/spec#For_statements
			delete(userState.teams, teamId)
		}
	}
}

func (c connection) updateUser(id uint64, user *model.User) {
	// If we don't know about the user we continue
	if user == nil {
		c.deleteUser(id)
		return
	}

	if userState, exists := c.userStates[id]; exists {
		c.nodesUpdated.users[id] = struct{}{}
		userState.user = *user
		c.updateTeamSubscriptionStates(userState)
	}
}

func (c connection) decrementActiveUserRef(id uint64) {
	if userState, exists := c.userStates[id]; exists {
		userState.activeUserRefCount -= 1
		c.updateTeamSubscriptionStates(userState)

		if userState.teamRefCount == 0 && userState.activeUserRefCount == 0 {
			c.deleteUser(id)
		}
	}
}

func (c connection) decrementTeamRefCountForUser(id uint64) {
	if userState, exists := c.userStates[id]; exists {
		userState.teamRefCount -= 1
		if userState.teamRefCount == 0 && userState.activeUserRefCount == 0 {
			c.deleteUser(id)
		}
	}
}

func (c connection) deleteUser(id uint64) {
	userState, exists := c.userStates[id]
	if !exists {
		return
	}
	c.nodesUpdated.users[id] = struct{}{}

	// iterate over teams and remove them
	for teamId := range userState.teams {
		c.decrementRefForTeam(teamId)
		delete(userState.teams, teamId)
	}

	userKey := fmt.Sprintf("/u/%d", id)
	err := c.ps.Unsubscribe(c.ctx, userKey)
	if err != nil {
		log.Printf("Error subscribing to user: %v", err)
		_ = c.ws.Close(websocket.StatusInternalError, err.Error())
	}
}

func (c connection) getTeamAndIncrementRef(id uint64) *teamState {
	teamState := c.getOrCreateTeam(id)
	teamState.refCount += 1
	return teamState
}

func (c connection) getOrCreateTeam(id uint64) *teamState {
	if _, exists := c.teamStates[id]; !exists {
		c.nodesUpdated.teams[id] = struct{}{}
		teamKey := fmt.Sprintf("/t/%d", id)
		err := c.ps.Subscribe(c.ctx, teamKey)
		if err != nil {
			log.Printf("Error subscribing to team: %v", err)
			_ = c.ws.Close(websocket.StatusInternalError, err.Error())
		}

		c.teamStates[id] = &teamState{
			users: make(map[uint64]struct{}),
		}

		team, _, err := model.GetTeam(c.ctx, c.server.etcd, id)
		if err != nil {
			log.Printf("Error getting user: %v", err)
			_ = c.ws.Close(websocket.StatusInternalError, err.Error())
		}

		c.updateTeam(id, team)
	}

	if team, exists := c.teamStates[id]; exists {
		return team
	} else {
		return nil
	}
}

func (c connection) updateTeam(id uint64, team *model.Team) {
	if teamState, exists := c.teamStates[id]; exists {
		c.nodesUpdated.teams[id] = struct{}{}
		if team == nil {
			c.deleteTeam(id)
		} else {
			teamState.team = *team
			for userId := range teamState.team.Users {
				if _, exists := teamState.users[userId]; !exists {
					c.getOrCreateUser(userId, true, false)
					teamState.users[userId] = struct{}{}
				}
			}
			for userId := range teamState.users {
				if _, exists := teamState.team.Users[userId]; !exists {
					c.decrementActiveUserRef(userId)
					delete(teamState.users, userId)
				}
			}
		}
	}
}

func (c connection) decrementRefForTeam(id uint64) {
	teamState, exists := c.teamStates[id]
	if !exists {
		return
	}
	teamState.refCount -= 1
	if teamState.refCount == 0 {
		c.deleteTeam(id)
	}
}

func (c connection) deleteTeam(id uint64) {
	teamState, exists := c.teamStates[id]
	if !exists {
		return
	}
	c.nodesUpdated.teams[id] = struct{}{}

	// iterate over teams and delete them
	for userID := range teamState.users {
		c.decrementTeamRefCountForUser(userID)
		delete(teamState.users, userID)
	}

	teamKey := fmt.Sprintf("/t/%d", id)
	err := c.ps.Unsubscribe(c.ctx, teamKey)
	if err != nil {
		log.Printf("Error subscribing to team: %v", err)
		_ = c.ws.Close(websocket.StatusInternalError, err.Error())
	}

	delete(c.teamStates, id)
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
	connection.getOrCreateSession(connection.sessionID)
	connection.flushTransmissions()

	var err error
	startedCh <- struct{}{}
	for msg := range connection.ps.Channel() {
		var value *[]byte
		key := msg.Channel
		if err = cbor.Unmarshal([]byte(msg.Payload), &value); err != nil {
			log.Printf("Error unmarshaling message: %v", err)
			_ = c.Close(websocket.StatusInternalError, err.Error())
		}

		if strings.HasPrefix("/S/", key) {
			var session *model.Session
			if value != nil {
				if err = cbor.Unmarshal(*value, session); err != nil {
					log.Printf("Error unmarshaling session: %v", err)
				}
			}
			id := strings.TrimPrefix(key, "/S/")
			connection.updateSession(id, session)
		}

		if strings.HasPrefix("/u/", key) {
			var userModel *model.User
			if value != nil {
				if err = cbor.Unmarshal(*value, userModel); err != nil {
					log.Printf("Error unmarshaling user: %v", err)
				}
			}
			id, err := strconv.ParseUint(strings.TrimPrefix(key, "/u/"), 10, 64)
			if err != nil {
				log.Printf("Error parsing user id: %v", err)
				continue
			}
			connection.updateUser(id, userModel)
		}

		if strings.HasPrefix("/t/", key) {
			var teamModel *model.Team
			if value != nil {
				if err = cbor.Unmarshal(*value, teamModel); err != nil {
					log.Printf("Error unmarshaling team: %v", err)
				}
			}
			id, err := strconv.ParseUint(strings.TrimPrefix(key, "/t/"), 10, 64)
			if err != nil {
				log.Printf("Error parsing team id: %v", err)
				continue
			}
			connection.updateTeam(id, teamModel)
		}

		connection.flushTransmissions()
		log.Printf("Would have propagated a change to %s (%s)", msg.Channel, hex.EncodeToString([]byte(msg.Payload)))
	}
}

func (c connection) flushTransmissions() {
	for sessionId := range c.nodesUpdated.sessions {
		if sessionState, exists := c.sessionStates[sessionId]; exists {
			c.transmitSessionState(sessionState)
		} else {
			c.transmitSessionState(nil)
		}
		delete(c.nodesUpdated.sessions, sessionId)
	}

	for userId := range c.nodesUpdated.users {
		if userState, exists := c.userStates[userId]; exists {
			c.transmitUserState(userId, userState)
		} else {
			c.transmitUserState(userId, nil)
		}
		delete(c.nodesUpdated.users, userId)
	}

	for teamId := range c.nodesUpdated.teams {
		if teamState, exists := c.teamStates[teamId]; exists {
			c.transmitTeamState(teamId, teamState)
		} else {
			c.transmitTeamState(teamId, nil)
		}
		delete(c.nodesUpdated.teams, teamId)
	}
}

func (c connection) transmitSessionState(session *sessionState) {
	var value *[]byte = nil

	if session != nil {
		intermediateVal, err := cbor.Marshal(session.model)
		value = &intermediateVal
		if err != nil {
			log.Printf("Error marshaling session: %v", err)
			_ = c.ws.Close(websocket.StatusInternalError, err.Error())
		}
	}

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

func (c connection) transmitUserState(id uint64, userState *userState) {
	var value *[]byte
	if userState != nil {
		user := userState.user
		var cleanedUser = model.User{}
		cleanedUser.ID = user.ID
		cleanedUser.Name = user.Name
		cleanedUser.Phone = user.Phone
		cleanedUser.Email = user.Email
		if userState.activeUserRefCount > 0 {
			cleanedUser.APIKeys = make(map[protocol.Hash]model.CredInfo, len(user.APIKeys))
			for key, value := range user.APIKeys {
				cleanedUser.APIKeys[key] = value
			}

			cleanedUser.WebKeys = make(map[string]model.CredInfo, len(user.WebKeys))
			for key, value := range user.APIKeys {
				cleanedUser.APIKeys[key] = value
			}
			cleanedUser.Teams = user.Teams
		}

		intermediateValue, err := cbor.Marshal(cleanedUser)
		value = &intermediateValue
		if err != nil {
			log.Printf("Error marshaling user: %v", err)
			_ = c.ws.Close(websocket.StatusInternalError, err.Error())
		}
	}

	if err := c.send(&WSMessage{
		Updates: []Update{
			{Key: []interface{}{"u", id}, Value: value},
		},
	}); err != nil {
		log.Printf("Error sending initial state: %v", err)

	}
}

func (c connection) transmitTeamState(id uint64, teamState *teamState) {
	var value *[]byte
	if teamState != nil {
		team := teamState.team
		// Scrub api keys
		team.APIKeys = make(map[protocol.Hash]model.CredInfo)

		intermediateValue, err := cbor.Marshal(team)
		value = &intermediateValue

		if err != nil {
			log.Printf("Error marshaling user: %v", err)
			_ = c.ws.Close(websocket.StatusInternalError, err.Error())
		}
	}

	if err := c.send(&WSMessage{
		Updates: []Update{
			{Key: []interface{}{"u", id}, Value: value},
		},
	}); err != nil {
		log.Printf("Error sending initial state: %v", err)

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
						if uid, ok := parts[1].(uint64); ok {
							// FIXME: only allow updating the current user!
							if len(parts) == 2 && u.Value != nil {
								if err := model.UpdateUser(c.ctx, c.server.etcd, uid, *u.Value); err != nil {
									_ = c.sendWSError(fmt.Sprintf("Could not update user: %v", err))
								}
								continue
							}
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
