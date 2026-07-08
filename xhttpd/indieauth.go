package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/xmit-co/xmitd/model"
	"github.com/xmit-co/xmitd/shared"
	"github.com/xmit-co/xmitd/storage"
	"github.com/zeebo/blake3"
	xhtml "golang.org/x/net/html"
)

// errNoFoundPage marks a user-facing "no such identity" outcome from resolveMe,
// as opposed to an internal (etcd/store) failure.
var errNoFoundPage = errors.New("no found.as page for this identity")

// resolveMe maps an IndieAuth `me` URL to the found.as page path that backs it
// and the canonical identity URL we assert. `me` is either https://found.as/<page>
// or a custom domain mapped to a page. Returns errNoFoundPage when there is no
// such page; other errors are internal.
func (s server) resolveMe(ctx context.Context, me string) (foundPath, canonical string, err error) {
	u, perr := url.Parse(strings.TrimSpace(me))
	if perr != nil || u.Host == "" {
		return "", "", errNoFoundPage
	}
	host := strings.ToLower(u.Hostname())
	isLocal := host == "localhost" || host == "127.0.0.1"
	if u.Scheme != "https" && !(u.Scheme == "http" && isLocal) {
		return "", "", errNoFoundPage
	}

	if host == shared.FoundDomain {
		seg := strings.Trim(u.EscapedPath(), "/")
		if seg == "" || strings.Contains(seg, "/") {
			return "", "", errNoFoundPage
		}
		dec, derr := url.PathUnescape(seg)
		if derr != nil {
			return "", "", errNoFoundPage
		}
		foundPath = dec
		canonical = "https://" + shared.FoundDomain + "/" + seg
	} else {
		d, _, derr := model.GetDomain(ctx, s.etcd, host)
		if derr != nil {
			return "", "", derr
		}
		if d == nil || d.Found == "" {
			return "", "", errNoFoundPage
		}
		foundPath = d.Found
		canonical = "https://" + host + "/"
	}

	if _, gerr := s.store.Get(ctx, path.Join("F", url.PathEscape(foundPath), "key"), false); gerr != nil {
		if gerr == storage.ErrMissing {
			return "", "", errNoFoundPage
		}
		return "", "", gerr
	}
	return foundPath, canonical, nil
}

// indieAuthTokenTTL bounds an issued access token's lifetime.
const indieAuthTokenTTL = 90 * 24 * 3600 // 90 days

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func generateIndieAuthCode() (string, error) { return randomToken() }

// tokenHash is the storage key for an access token: resource servers present
// the raw token and we look it up by this hash, so the token is never stored.
func tokenHash(token string) string {
	sum := blake3.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// verifyPKCE checks a code_verifier against the stored challenge. IndieAuth
// mandates S256; we also accept plain for the rare client that uses it.
func verifyPKCE(method, verifier, challenge string) bool {
	if verifier == "" {
		return false
	}
	switch strings.ToUpper(method) {
	case "S256":
		sum := sha256.Sum256([]byte(verifier))
		return base64.RawURLEncoding.EncodeToString(sum[:]) == challenge
	case "", "PLAIN":
		return verifier == challenge
	default:
		return false
	}
}

// validateClientRedirect enforces IndieAuth's redirect_uri rules: a redirect on
// the same host as client_id is trusted; otherwise the client must advertise it.
func validateClientRedirect(ctx context.Context, clientID, redirectURI string) error {
	cu, err := url.Parse(clientID)
	if err != nil || cu.Host == "" || (cu.Scheme != "https" && cu.Hostname() != "localhost" && cu.Hostname() != "127.0.0.1") {
		return fmt.Errorf("invalid client_id")
	}
	ru, err := url.Parse(redirectURI)
	if err != nil || ru.Host == "" {
		return fmt.Errorf("invalid redirect_uri")
	}
	if strings.EqualFold(cu.Hostname(), ru.Hostname()) {
		return nil
	}
	allowed, err := fetchClientRedirects(ctx, clientID)
	if err != nil {
		return fmt.Errorf("could not verify client redirect_uri")
	}
	for _, a := range allowed {
		if a == redirectURI {
			return nil
		}
	}
	return fmt.Errorf("redirect_uri is not registered by the client")
}

var linkHeaderRedirect = regexp.MustCompile(`<([^>]+)>\s*;[^,]*\brel\s*=\s*"?redirect_uri"?`)

// fetchClientRedirects returns the redirect_uris a client advertises, from Link
// headers and rel="redirect_uri" elements in its client_id document.
func fetchClientRedirects(ctx context.Context, clientID string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, clientID, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	base, _ := url.Parse(clientID)
	resolve := func(ref string) string {
		if u, err := url.Parse(strings.TrimSpace(ref)); err == nil && base != nil {
			return base.ResolveReference(u).String()
		}
		return ref
	}

	var out []string
	for _, lh := range resp.Header.Values("Link") {
		for _, m := range linkHeaderRedirect.FindAllStringSubmatch(lh, -1) {
			out = append(out, resolve(m[1]))
		}
	}

	z := xhtml.NewTokenizer(io.LimitReader(resp.Body, 512*1024))
	for {
		tt := z.Next()
		if tt == xhtml.ErrorToken {
			break
		}
		if tt != xhtml.StartTagToken && tt != xhtml.SelfClosingTagToken {
			continue
		}
		t := z.Token()
		if t.Data != "link" && t.Data != "a" {
			continue
		}
		var rel, href string
		for _, a := range t.Attr {
			switch a.Key {
			case "rel":
				rel = a.Val
			case "href":
				href = a.Val
			}
		}
		if href == "" {
			continue
		}
		for _, r := range strings.Fields(rel) {
			if r == "redirect_uri" {
				out = append(out, resolve(href))
				break
			}
		}
	}
	return out, nil
}

func indieAuthCORS(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
}

func indieAuthError(w http.ResponseWriter, status int, code, desc string) {
	indieAuthCORS(w)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": desc})
}

// serveIndieAuthPreflight answers CORS preflights for browser-based clients.
func serveIndieAuthPreflight(w http.ResponseWriter) {
	indieAuthCORS(w)
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
	w.WriteHeader(http.StatusNoContent)
}

func (s server) serveIndieAuthMetadata(w http.ResponseWriter, _ *http.Request) {
	base := "https://" + shared.BeFoundDomain
	meta := map[string]any{
		"issuer":                                         base + "/",
		"authorization_endpoint":                         base + "/indieauth",
		"token_endpoint":                                 base + "/indieauth/token",
		"code_challenge_methods_supported":               []string{"S256"},
		"response_types_supported":                       []string{"code"},
		"grant_types_supported":                          []string{"authorization_code"},
		"scopes_supported":                               []string{"profile", "email"},
		"response_modes_supported":                       []string{"query"},
		"authorization_response_iss_parameter_supported": true,
	}
	indieAuthCORS(w)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_ = json.NewEncoder(w).Encode(meta)
}

// serveIndieAuthResolve lets the consent SPA turn a custom-domain `me` into the
// found.as page path it must derive the key for.
func (s server) serveIndieAuthResolve(w http.ResponseWriter, r *http.Request) {
	indieAuthCORS(w)
	foundPath, canonical, err := s.resolveMe(r.Context(), r.URL.Query().Get("me"))
	if err != nil {
		if err == errNoFoundPage {
			http.Error(w, "not found", http.StatusNotFound)
		} else {
			internalError(w, err)
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"path": foundPath, "me": canonical})
}

// consumeIndieAuthCode validates a code-exchange request shared by the
// authorization and token endpoints: it parses the form, redeems the code once,
// and checks client_id, redirect_uri and PKCE. On any failure it writes the
// error response and returns nil.
func (s server) consumeIndieAuthCode(w http.ResponseWriter, r *http.Request) *model.IndieAuthCode {
	if err := r.ParseForm(); err != nil {
		indieAuthError(w, http.StatusBadRequest, "invalid_request", "malformed request")
		return nil
	}
	// Legacy clients (notably indieauth.com) omit grant_type entirely; accept a
	// missing value and reject only an explicit non-authorization_code grant.
	if gt := r.PostForm.Get("grant_type"); gt != "" && gt != "authorization_code" {
		indieAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "expected authorization_code")
		return nil
	}
	code := r.PostForm.Get("code")
	if code == "" {
		indieAuthError(w, http.StatusBadRequest, "invalid_request", "missing code")
		return nil
	}
	rec, err := model.GetAndDeleteIndieAuthCode(r.Context(), s.etcd, code)
	if err != nil {
		internalError(w, err)
		return nil
	}
	if rec == nil {
		indieAuthError(w, http.StatusBadRequest, "invalid_grant", "unknown or expired code")
		return nil
	}
	if r.PostForm.Get("client_id") != rec.ClientID || r.PostForm.Get("redirect_uri") != rec.RedirectURI {
		indieAuthError(w, http.StatusBadRequest, "invalid_grant", "client_id or redirect_uri mismatch")
		return nil
	}
	if rec.CodeChallenge != "" && !verifyPKCE(rec.Method, r.PostForm.Get("code_verifier"), rec.CodeChallenge) {
		indieAuthError(w, http.StatusBadRequest, "invalid_grant", "PKCE verification failed")
		return nil
	}
	return rec
}

// indieAuthProfile builds the profile object for the profile/email scopes from
// the page's published profile. Returns nil when neither scope was granted or
// there's nothing to share. Best-effort: a failed pub load just omits details.
func (s server) indieAuthProfile(ctx context.Context, rec *model.IndieAuthCode) map[string]any {
	var wantProfile, wantEmail bool
	for _, sc := range strings.Fields(rec.Scope) {
		switch sc {
		case "profile":
			wantProfile = true
		case "email":
			wantEmail = true
		}
	}
	if !wantProfile && !wantEmail {
		return nil
	}
	var pub *foundPub
	if rec.Path != "" {
		pub, _ = s.loadFoundPub(ctx, rec.Path)
	}
	prof := map[string]any{}
	if wantProfile {
		prof["url"] = rec.Me
		if pub != nil && pub.Profile != nil {
			if pub.Profile.Name != "" {
				prof["name"] = pub.Profile.Name
			}
			if pub.Profile.Photo != "" {
				prof["photo"] = pub.Profile.Photo
			}
		}
	}
	if wantEmail && pub != nil && pub.Profile != nil && pub.Profile.Email != "" {
		prof["email"] = pub.Profile.Email
	}
	if len(prof) == 0 {
		return nil
	}
	return prof
}

// serveIndieAuthVerify is the authorization endpoint's code-exchange (POST): it
// redeems a code and returns the authenticated profile URL (plus profile info
// when the profile/email scopes were granted).
func (s server) serveIndieAuthVerify(w http.ResponseWriter, r *http.Request) {
	rec := s.consumeIndieAuthCode(w, r)
	if rec == nil {
		return
	}
	resp := map[string]any{"me": rec.Me}
	if prof := s.indieAuthProfile(r.Context(), rec); prof != nil {
		resp["profile"] = prof
	}
	indieAuthCORS(w)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// serveIndieAuthToken is the token endpoint (POST): it redeems a code that
// carried a scope and issues a Bearer access token.
func (s server) serveIndieAuthToken(w http.ResponseWriter, r *http.Request) {
	rec := s.consumeIndieAuthCode(w, r)
	if rec == nil {
		return
	}
	if strings.TrimSpace(rec.Scope) == "" {
		// No scope means authentication only; the profile-URL response from the
		// authorization endpoint is the right answer, not an access token.
		indieAuthError(w, http.StatusBadRequest, "invalid_scope", "no scope was granted; use the authorization endpoint for sign-in")
		return
	}
	token, err := randomToken()
	if err != nil {
		internalError(w, err)
		return
	}
	if err := model.PutIndieAuthToken(r.Context(), s.etcd, tokenHash(token), &model.IndieAuthToken{
		Me:       rec.Me,
		ClientID: rec.ClientID,
		Scope:    rec.Scope,
	}, indieAuthTokenTTL); err != nil {
		internalError(w, err)
		return
	}
	resp := map[string]any{
		"access_token": token,
		"token_type":   "Bearer",
		"scope":        rec.Scope,
		"me":           rec.Me,
	}
	if prof := s.indieAuthProfile(r.Context(), rec); prof != nil {
		resp["profile"] = prof
	}
	indieAuthCORS(w)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// serveIndieAuthTokenInfo verifies a Bearer access token (GET with an
// Authorization header) for resource servers, returning its me/client_id/scope.
func (s server) serveIndieAuthTokenInfo(w http.ResponseWriter, r *http.Request) {
	indieAuthCORS(w)
	w.Header().Set("Content-Type", "application/json")
	const prefix = "Bearer "
	auth := r.Header.Get("Authorization")
	if len(auth) <= len(prefix) || !strings.EqualFold(auth[:len(prefix)], prefix) {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{"active": false})
		return
	}
	rec, err := model.GetIndieAuthToken(r.Context(), s.etcd, tokenHash(strings.TrimSpace(auth[len(prefix):])))
	if err != nil {
		internalError(w, err)
		return
	}
	if rec == nil {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{"active": false})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"active":    true,
		"me":        rec.Me,
		"client_id": rec.ClientID,
		"scope":     rec.Scope,
	})
}
