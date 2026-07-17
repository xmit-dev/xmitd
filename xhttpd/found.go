package main

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/base64"
	"fmt"
	"github.com/fxamacker/cbor/v2"
	dohdns "github.com/likexian/doh-go/dns"
	"github.com/xmit-co/xmitd/model"
	"github.com/xmit-co/xmitd/shared"
	"github.com/xmit-co/xmitd/storage"
	"github.com/zeebo/blake3"
	etcdc "go.etcd.io/etcd/client/v3"
	"go.uber.org/zap"
	"golang.org/x/crypto/nacl/sign"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
	"html"
	"math"
	"mime"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type foundRequest struct {
	_      struct{} `cbor:",toarray"`
	Code   uint8
	PubKey [32]byte
	Signed []byte
}

type foundPub struct {
	Redir string `cbor:"redir"`
	HTML  string `cbor:"html"`
	// Lang is the language of HTML, the default variant; LangHTML holds full
	// alternative renderings keyed by lowercase language tag (e.g. "fr"),
	// negotiated at serve time from ?lang= and Accept-Language.
	Lang     string              `cbor:"lang,omitempty"`
	LangHTML map[string]string   `cbor:"langHtml,omitempty"`
	MIME     string              `cbor:"mime"`
	Bytes    []byte              `cbor:"bytes"`
	Subs     map[string]foundSub `cbor:"subs,omitempty"`
	Profile  *foundProfile       `cbor:"profile,omitempty"`
}

// foundProfile is the page owner's profile, published with the page and
// returned by the IndieAuth profile/email scopes. The profile URL is not stored
// here; it's the identity that signed in.
type foundProfile struct {
	Name  string `cbor:"name,omitempty"`
	Photo string `cbor:"photo,omitempty"`
	Email string `cbor:"email,omitempty"`
}

// foundSub is a subresource published atomically with its page and served at
// <name>/<sub> (e.g. the social preview image at <name>/og).
type foundSub struct {
	MIME  string `cbor:"mime"`
	Bytes []byte `cbor:"bytes"`
}

type foundUpdatePayload struct {
	_         struct{} `cbor:",toarray"`
	Timestamp time.Time
	Path      string
	Priv      []byte
	Pub       []byte
}

type foundGetPayload struct {
	_         struct{} `cbor:",toarray"`
	Timestamp time.Time
	Path      string
}

type foundRekeyPayload struct {
	_         struct{} `cbor:",toarray"`
	Timestamp time.Time
	Path      string
	NewKey    [32]byte
}

type foundRenamePayload struct {
	_         struct{} `cbor:",toarray"`
	Timestamp time.Time
	Path      string
	NewPath   string
	// The page key is derived from the path, so a rename must re-key to the key
	// the new path's password derives — otherwise the owner couldn't unlock it.
	NewKey [32]byte
}

// foundPageSubkeys are the object-storage keys that make up a page under
// F/{escaped}/. Subresources (e.g. the og image) live inside the pub blob, so
// they travel with it; custom-domain mappings live in etcd, not here. Keep this
// list in sync if a page ever gains a new top-level storage key.
var foundPageSubkeys = []string{"key", "priv", "pub"}

type foundDomainPayload struct {
	_         struct{} `cbor:",toarray"`
	Timestamp time.Time
	Path      string
	Domain    string
}

// foundIndieAuthPayload is signed by the page key to authorize an IndieAuth
// sign-in. The fields mirror the client's authorization request; the server
// re-resolves Me to a page path and checks the signer owns it.
type foundIndieAuthPayload struct {
	_                   struct{} `cbor:",toarray"`
	Timestamp           time.Time
	Me                  string
	ClientID            string
	RedirectURI         string
	CodeChallenge       string
	CodeChallengeMethod string
	Scope               string
}

type foundDomainStatus struct {
	// Label is the page-specific token the domain's DNS must name.
	Label      string `cbor:"label"`
	Target     string `cbor:"target"`
	Apex       bool   `cbor:"apex"`
	Mapped     bool   `cbor:"mapped"`
	Conflict   bool   `cbor:"conflict,omitempty"`
	Bound      bool   `cbor:"bound"`
	Reachable  bool   `cbor:"reachable"`
	ReachError string `cbor:"reachError,omitempty"`
	Cert       bool   `cbor:"cert"`
	CertError  string `cbor:"certError,omitempty"`
	CertPaused bool   `cbor:"certPaused,omitempty"`
}

// pageLabel is the DNS label a domain's owner must name to prove they intend to
// point at this specific found.as page. It need not be secret: mapping also
// requires a signature by the page key, so an attacker can forge neither the
// signature (no password) nor this label in someone else's zone (no DNS control).
// Derived from the path so it survives password changes.
func pageLabel(pagePath string) string {
	h := blake3.Sum256([]byte(shared.FoundDomain + "/" + pagePath))
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(h[:10]))
}

// verifyFoundBinding reports whether domain's DNS names label — either via a
// CNAME to {label}.{FoundDomain} (subdomains) or a `found={label}` TXT record
// (bare domains, where CNAME is not allowed at the apex).
func (s server) verifyFoundBinding(ctx context.Context, domain, label string) bool {
	target := label + "." + shared.FoundDomain + "."
	if cname, err := s.solver.Query(ctx, dohdns.Domain(domain), dohdns.TypeCNAME); err == nil {
		for _, rec := range cname.Answer {
			if strings.EqualFold(strings.TrimSuffix(rec.Data, ".")+".", target) {
				return true
			}
		}
	}
	if txt, err := s.solver.Query(ctx, dohdns.Domain(domain), dohdns.TypeTXT); err == nil {
		for _, rec := range txt.Answer {
			if strings.Trim(rec.Data, `"`) == "found="+label {
				return true
			}
		}
	}
	return false
}

var foundDomainPattern = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$`)

// validateFoundDomain normalizes a user-supplied domain name and rejects
// invalid names and domains we operate ourselves.
func validateFoundDomain(domain string) (string, error) {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	ascii, err := idna.Lookup.ToASCII(domain)
	if err != nil {
		return "", fmt.Errorf("invalid domain name")
	}
	domain = ascii
	if len(domain) > 253 || !foundDomainPattern.MatchString(domain) {
		return "", fmt.Errorf("invalid domain name")
	}
	for _, reserved := range []string{shared.OurDomain, shared.FoundDomain, shared.BeFoundDomain, shared.ZeroPWDomain, shared.FastDNSDomain} {
		if domain == reserved || strings.HasSuffix(domain, "."+reserved) {
			return "", fmt.Errorf("this domain is operated by us")
		}
	}
	for _, suffix := range shared.FreeForAllSuffixes {
		if strings.HasSuffix(domain, suffix) || domain == strings.TrimPrefix(suffix, ".") {
			return "", fmt.Errorf("this domain is operated by us")
		}
	}
	return domain, nil
}

// authFoundPage verifies that pubKey claimed the page at pagePath.
// On failure it writes an error response and returns false.
func (s server) authFoundPage(w http.ResponseWriter, r *http.Request, pagePath string, pubKey [32]byte) bool {
	if pagePath == "" {
		http.Error(w, "Invalid path", http.StatusBadRequest)
		return false
	}
	key, err := s.store.Get(r.Context(), path.Join("F", url.PathEscape(pagePath), "key"), false)
	if err != nil {
		if err == storage.ErrMissing {
			http.Error(w, "Not found", http.StatusNotFound)
		} else {
			internalError(w, err)
		}
		return false
	}
	if !bytes.Equal(key, pubKey[:]) {
		http.Error(w, "Invalid public key", http.StatusForbidden)
		return false
	}
	return true
}

func (s server) serveBeFound(w http.ResponseWriter, r *http.Request) {
	reader := http.MaxBytesReader(w, r.Body, 11*1024*1024)
	var req foundRequest
	if err := cbor.NewDecoder(reader).Decode(&req); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}
	_ = reader.Close()

	switch req.Code {
	case 1:
		// Verify signature
		payload, ok := sign.Open(nil, req.Signed, &req.PubKey)
		if !ok {
			http.Error(w, "Invalid signature", http.StatusBadRequest)
			return
		}
		var update foundUpdatePayload
		if err := cbor.Unmarshal(payload, &update); err != nil {
			http.Error(w, "Invalid payload", http.StatusBadRequest)
			return
		}
		if math.Abs(time.Since(update.Timestamp).Seconds()) > 60.0 {
			http.Error(w, "Time mismatch", http.StatusBadRequest)
			return
		}
		pathPrefix := path.Join("F", url.PathEscape(update.Path))
		keyPath := path.Join(pathPrefix, "key")
		pubKey, err := s.store.Get(r.Context(), keyPath, false)
		if err != nil {
			if err == storage.ErrMissing {
				if err := s.store.Put(r.Context(), keyPath, req.PubKey[:]); err != nil {
					internalError(w, err)
					return
				}
				// First claim of this page: announce it.
				go shared.Announce(shared.FoundClaimedNotification(update.Path))
			} else {
				internalError(w, err)
				return
			}
		} else {
			if !bytes.Equal(pubKey, req.PubKey[:]) {
				http.Error(w, "Invalid public key", http.StatusForbidden)
				return
			}
		}
		if err := s.store.Put(r.Context(), path.Join(pathPrefix, "priv"), update.Priv); err != nil {
			internalError(w, err)
			return
		}
		if err := s.store.Put(r.Context(), path.Join(pathPrefix, "pub"), update.Pub); err != nil {
			internalError(w, err)
			return
		}
		return
	case 2:
		payload, ok := sign.Open(nil, req.Signed, &req.PubKey)
		if !ok {
			http.Error(w, "Invalid signature", http.StatusBadRequest)
			return
		}
		var get foundGetPayload
		if err := cbor.Unmarshal(payload, &get); err != nil {
			http.Error(w, "Invalid payload", http.StatusBadRequest)
			return
		}
		if math.Abs(time.Since(get.Timestamp).Seconds()) > 60.0 {
			http.Error(w, "Time mismatch", http.StatusBadRequest)
			return
		}
		pathPrefix := path.Join("F", url.PathEscape(get.Path))
		keyPath := path.Join(pathPrefix, "key")
		pubKey, err := s.store.Get(r.Context(), keyPath, false)
		if err != nil {
			if err != storage.ErrMissing {
				internalError(w, err)
				return
			}
		} else {
			if !bytes.Equal(pubKey, req.PubKey[:]) {
				http.Error(w, "Invalid public key", http.StatusForbidden)
				return
			}
		}
		priv, err := s.store.Get(r.Context(), path.Join(pathPrefix, "priv"), false)
		if err != nil {
			if err != storage.ErrMissing {
				internalError(w, err)
			} else {
				http.Error(w, "Not found", http.StatusNotFound)
			}
			return
		}
		if _, err := w.Write(priv); err != nil {
			internalError(w, err)
		}
		return
	case 3:
		payload, ok := sign.Open(nil, req.Signed, &req.PubKey)
		if !ok {
			http.Error(w, "Invalid signature", http.StatusBadRequest)
			return
		}
		var rekey foundRekeyPayload
		if err := cbor.Unmarshal(payload, &rekey); err != nil {
			http.Error(w, "Invalid payload", http.StatusBadRequest)
			return
		}
		if math.Abs(time.Since(rekey.Timestamp).Seconds()) > 60.0 {
			http.Error(w, "Time mismatch", http.StatusBadRequest)
			return
		}
		keyPath := path.Join("F", url.PathEscape(rekey.Path), "key")
		oldKey, err := s.store.Get(r.Context(), keyPath, false)
		if err != nil {
			if err != storage.ErrMissing {
				internalError(w, err)
				return
			}
		} else {
			if !bytes.Equal(oldKey, req.PubKey[:]) {
				http.Error(w, "Invalid public key", http.StatusForbidden)
				return
			}
		}
		if err := s.store.Put(r.Context(), keyPath, rekey.NewKey[:]); err != nil {
			internalError(w, err)
			return
		}
		return
	case 4, 5, 6, 7:
		// Custom domains: 4 = map, 5 = unmap, 6 = status, 7 = list
		payload, ok := sign.Open(nil, req.Signed, &req.PubKey)
		if !ok {
			http.Error(w, "Invalid signature", http.StatusBadRequest)
			return
		}
		var p foundDomainPayload
		if err := cbor.Unmarshal(payload, &p); err != nil {
			http.Error(w, "Invalid payload", http.StatusBadRequest)
			return
		}
		if math.Abs(time.Since(p.Timestamp).Seconds()) > 60.0 {
			http.Error(w, "Time mismatch", http.StatusBadRequest)
			return
		}
		if !s.authFoundPage(w, r, p.Path, req.PubKey) {
			return
		}
		if req.Code == 7 {
			domains, err := model.GetFoundDomains(r.Context(), s.etcd, p.Path)
			if err != nil {
				internalError(w, err)
				return
			}
			if domains == nil {
				domains = []string{}
			}
			b, err := cbor.Marshal(domains)
			if err != nil {
				internalError(w, err)
				return
			}
			w.Header().Set("Content-Type", "application/cbor")
			_, _ = w.Write(b)
			return
		}
		domain, err := validateFoundDomain(p.Domain)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		switch req.Code {
		case 4:
			// Proof of intent: the domain's DNS must name this page, so a domain
			// merely pointed at found.as can't be claimed by someone else's page.
			if !s.verifyFoundBinding(r.Context(), domain, pageLabel(p.Path)) {
				http.Error(w, "domain does not point to this page yet", http.StatusConflict)
				return
			}
			if err := shared.CheckDomainReachable(r.Context(), domain); err != nil {
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
			if err := model.MapFoundDomain(r.Context(), s.etcd, domain, p.Path); err != nil {
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
			return
		case 5:
			if err := model.UnmapFoundDomain(r.Context(), s.etcd, domain, p.Path); err != nil {
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
			return
		case 6:
			d, _, err := model.GetDomain(r.Context(), s.etcd, domain)
			if err != nil {
				internalError(w, err)
				return
			}
			label := pageLabel(p.Path)
			// Apex = registrable domain (its own eTLD+1 per the Public Suffix
			// List), which can't hold a CNAME and so needs the A/AAAA+TXT form.
			etld1, psErr := publicsuffix.EffectiveTLDPlusOne(domain)
			st := foundDomainStatus{
				Label:  label,
				Target: label + "." + shared.FoundDomain,
				Apex:   psErr == nil && etld1 == domain,
			}
			if d != nil {
				if d.Found == p.Path {
					st.Mapped = true
					// Only the owning page may see this domain's cert state.
					if d.Cert != nil {
						st.CertError = d.Cert.LastErr
						st.CertPaused = d.Cert.Paused
					}
				} else {
					st.Conflict = true
				}
			}
			if st.Mapped {
				// Test for a non-empty (issued) cert without transferring the
				// certificate bundle and private key into this handler.
				certResp, err := s.etcd.Txn(r.Context()).
					If(etcdc.Compare(etcdc.CreateRevision(model.CertificateKey(domain)), "!=", 0),
						etcdc.Compare(etcdc.Value(model.CertificateKey(domain)), "!=", "")).
					Commit()
				if err != nil {
					internalError(w, err)
					return
				}
				st.Cert = certResp.Succeeded
			}
			if st.Cert {
				st.Bound = true
				st.Reachable = true
			} else if !st.Conflict {
				st.Bound = st.Mapped || s.verifyFoundBinding(r.Context(), domain, label)
				if err := shared.CheckDomainReachable(r.Context(), domain); err != nil {
					st.ReachError = err.Error()
				} else {
					st.Reachable = true
				}
			}
			b, err := cbor.Marshal(st)
			if err != nil {
				internalError(w, err)
				return
			}
			w.Header().Set("Content-Type", "application/cbor")
			_, _ = w.Write(b)
			return
		}
		return
	case 8:
		// Rename: move the page from Path to NewPath.
		payload, ok := sign.Open(nil, req.Signed, &req.PubKey)
		if !ok {
			http.Error(w, "Invalid signature", http.StatusBadRequest)
			return
		}
		var ren foundRenamePayload
		if err := cbor.Unmarshal(payload, &ren); err != nil {
			http.Error(w, "Invalid payload", http.StatusBadRequest)
			return
		}
		if math.Abs(time.Since(ren.Timestamp).Seconds()) > 60.0 {
			http.Error(w, "Time mismatch", http.StatusBadRequest)
			return
		}
		if ren.NewPath == "" || ren.NewPath == ren.Path {
			http.Error(w, "Invalid new path", http.StatusBadRequest)
			return
		}
		if !s.authFoundPage(w, r, ren.Path, req.PubKey) {
			return
		}
		oldPrefix := path.Join("F", url.PathEscape(ren.Path))
		newPrefix := path.Join("F", url.PathEscape(ren.NewPath))
		// Refuse to clobber a page that already exists at the new address.
		if _, err := s.store.Get(r.Context(), path.Join(newPrefix, "key"), false); err == nil {
			http.Error(w, "Address already taken", http.StatusConflict)
			return
		} else if err != storage.ErrMissing {
			internalError(w, err)
			return
		}
		// Copy the content to the new location, then key it for the new address.
		for _, sub := range []string{"priv", "pub"} {
			val, err := s.store.Get(r.Context(), path.Join(oldPrefix, sub), false)
			if err == storage.ErrMissing {
				continue
			}
			if err != nil {
				internalError(w, err)
				return
			}
			if err := s.store.Put(r.Context(), path.Join(newPrefix, sub), val); err != nil {
				internalError(w, err)
				return
			}
		}
		if err := s.store.Put(r.Context(), path.Join(newPrefix, "key"), ren.NewKey[:]); err != nil {
			internalError(w, err)
			return
		}
		// Repoint any custom domains (and their index) before removing the old
		// page, so they never point at a path that no longer exists.
		if err := model.RenameFoundPageDomains(r.Context(), s.etcd, ren.Path, ren.NewPath); err != nil {
			internalError(w, err)
			return
		}
		for _, sub := range foundPageSubkeys {
			if err := s.store.Delete(r.Context(), path.Join(oldPrefix, sub)); err != nil {
				internalError(w, err)
				return
			}
		}
		return
	case 9:
		// Delete: remove the page and release its custom domains.
		payload, ok := sign.Open(nil, req.Signed, &req.PubKey)
		if !ok {
			http.Error(w, "Invalid signature", http.StatusBadRequest)
			return
		}
		var del foundGetPayload
		if err := cbor.Unmarshal(payload, &del); err != nil {
			http.Error(w, "Invalid payload", http.StatusBadRequest)
			return
		}
		if math.Abs(time.Since(del.Timestamp).Seconds()) > 60.0 {
			http.Error(w, "Time mismatch", http.StatusBadRequest)
			return
		}
		if !s.authFoundPage(w, r, del.Path, req.PubKey) {
			return
		}
		domains, err := model.GetFoundDomains(r.Context(), s.etcd, del.Path)
		if err != nil {
			internalError(w, err)
			return
		}
		for _, d := range domains {
			if err := model.UnmapFoundDomain(r.Context(), s.etcd, d, del.Path); err != nil {
				internalError(w, err)
				return
			}
		}
		prefix := path.Join("F", url.PathEscape(del.Path))
		for _, sub := range foundPageSubkeys {
			if err := s.store.Delete(r.Context(), path.Join(prefix, sub)); err != nil {
				internalError(w, err)
				return
			}
		}
		return
	case 10:
		// Mint an IndieAuth authorization code once the page owner approves a
		// sign-in. The signature proves ownership of the page backing Me.
		payload, ok := sign.Open(nil, req.Signed, &req.PubKey)
		if !ok {
			http.Error(w, "Invalid signature", http.StatusBadRequest)
			return
		}
		var ia foundIndieAuthPayload
		if err := cbor.Unmarshal(payload, &ia); err != nil {
			http.Error(w, "Invalid payload", http.StatusBadRequest)
			return
		}
		if math.Abs(time.Since(ia.Timestamp).Seconds()) > 60.0 {
			http.Error(w, "Time mismatch", http.StatusBadRequest)
			return
		}
		foundPath, canonicalMe, err := s.resolveMe(r.Context(), ia.Me)
		if err != nil {
			if err == errNoFoundPage {
				http.Error(w, "Unknown identity", http.StatusBadRequest)
			} else {
				internalError(w, err)
			}
			return
		}
		// authFoundPage re-loads F/{path}/key and confirms it equals the signer.
		if !s.authFoundPage(w, r, foundPath, req.PubKey) {
			return
		}
		if err := validateClientRedirect(r.Context(), ia.ClientID, ia.RedirectURI); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		code, err := generateIndieAuthCode()
		if err != nil {
			internalError(w, err)
			return
		}
		if err := model.PutIndieAuthCode(r.Context(), s.etcd, code, &model.IndieAuthCode{
			Me:            canonicalMe,
			ClientID:      ia.ClientID,
			RedirectURI:   ia.RedirectURI,
			CodeChallenge: ia.CodeChallenge,
			Method:        ia.CodeChallengeMethod,
			Scope:         ia.Scope,
			Path:          foundPath,
		}); err != nil {
			internalError(w, err)
			return
		}
		b, err := cbor.Marshal(map[string]string{"code": code, "me": canonicalMe})
		if err != nil {
			internalError(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/cbor")
		_, _ = w.Write(b)
		return
	default:
		http.Error(w, "Invalid code", http.StatusBadRequest)
	}
}

// serveFoundReserved handles the robots.txt and sitemap.xml paths common to the
// found.as host and custom found.as domains, advertising host as the canonical
// origin. It reports whether it handled the request.
func serveFoundReserved(w http.ResponseWriter, r *http.Request, host string) bool {
	switch r.URL.Path {
	case "/robots.txt":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = fmt.Fprintf(w, "User-agent: *\nAllow: /\n\nSitemap: https://%s/sitemap.xml\n", host)
		return true
	case "/sitemap.xml":
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = fmt.Fprintf(w,
			`<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://%s/</loc></url></urlset>`,
			host)
		return true
	}
	return false
}

func (s server) serveFound(w http.ResponseWriter, r *http.Request) {
	shared.Logger.Info("serveFound", zap.String("path", r.URL.Path))
	// found.as pages may be embedded anywhere.
	w.Header().Del("X-Frame-Options")
	// Reserved paths take precedence over claimed entries.
	if serveFoundReserved(w, r, shared.FoundDomain) {
		return
	}
	w.Header().Set("Cache-Control", "no-cache")
	name := r.URL.Path[1:]
	if s.serveFoundPub(w, r, name) {
		return
	}
	// Exact page names win over subresources, so pages claimed at slashed
	// names before subresources existed keep serving.
	if i := strings.LastIndex(name, "/"); i > 0 && i+1 < len(name) {
		if s.serveFoundSub(w, r, name[:i], name[i+1:]) {
			return
		}
	}
	if r.URL.Path == "/" {
		http.Redirect(w, r, "https://"+shared.BeFoundDomain+"/", http.StatusFound)
		return
	}
	claimURL := "https://" + shared.BeFoundDomain + "/" + url.PathEscape(r.URL.Path[1:])
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = fmt.Fprintf(w,
		"<!DOCTYPE html><html><head><title>Not found</title></head><body><h1>Not found</h1><p>Nothing is published at %s yet. <a href=%q>Claim it</a>.</p></body></html>",
		html.EscapeString(r.URL.Path), claimURL)
}

// serveFoundDomain serves the found.as page claimed at name on a custom domain.
func (s server) serveFoundDomain(w http.ResponseWriter, r *http.Request, name string) {
	// found.as pages may be embedded anywhere.
	w.Header().Del("X-Frame-Options")
	host := strings.SplitN(r.Host, ":", 2)[0]
	if serveFoundReserved(w, r, host) {
		return
	}
	w.Header().Set("Cache-Control", "no-cache")
	if r.URL.Path == "/" {
		if !s.serveFoundPub(w, r, name) {
			http.NotFound(w, r)
		}
		return
	}
	// Subresources are addressed same-origin as /<name>/<sub>, matching the
	// found.as/<name>/<sub> layout, so the published HTML can reference them with
	// a single root-relative URL that resolves on both origins with no
	// third-party request. Accept the bare /<sub> form too for older pages.
	reqPath := r.URL.Path[1:]
	sub := reqPath
	if prefix := name + "/"; strings.HasPrefix(reqPath, prefix) {
		sub = reqPath[len(prefix):]
	}
	if sub == "" || strings.Contains(sub, "/") || !s.serveFoundSub(w, r, name, sub) {
		http.NotFound(w, r)
	}
}

// loadFoundPub returns nil without error when no page is claimed at name.
func (s server) loadFoundPub(ctx context.Context, name string) (*foundPub, error) {
	stored, err := s.store.Get(ctx, path.Join("F", url.PathEscape(name), "pub"), false)
	if err != nil {
		if err == storage.ErrMissing {
			return nil, nil
		}
		return nil, err
	}
	var pub foundPub
	if err := cbor.Unmarshal(stored, &pub); err != nil {
		return nil, err
	}
	return &pub, nil
}

// serveFoundPub writes the content published for the page claimed at name.
// It writes nothing and returns false if no page is published there; an empty
// record (e.g. a retired pre-subresource preview page) counts as unpublished
// so the request can fall through to subresource resolution.
func (s server) serveFoundPub(w http.ResponseWriter, r *http.Request, name string) bool {
	pub, err := s.loadFoundPub(r.Context(), name)
	if err != nil {
		internalError(w, err)
		return true
	}
	if pub == nil || (pub.Redir == "" && pub.HTML == "" && len(pub.Bytes) == 0) {
		return false
	}
	if pub.Redir != "" {
		u, err := url.Parse(pub.Redir)
		if err != nil || (u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https") {
			http.Error(w, "Invalid redirect", http.StatusBadRequest)
			return true
		}
		http.Redirect(w, r, pub.Redir, http.StatusFound)
		return true
	}
	if pub.HTML != "" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// IndieAuth discovery (https://indieauth.spec.indieweb.org/#discovery-0):
		// advertised as HTTP Link headers so the HTML stays free of it.
		base := "https://" + shared.BeFoundDomain
		w.Header().Add("Link", "<"+base+"/.well-known/oauth-authorization-server>; rel=\"indieauth-metadata\"")
		w.Header().Add("Link", "<"+base+"/indieauth>; rel=\"authorization_endpoint\"")
		lang, html := pickFoundLang(pub, r)
		if lang != "" {
			w.Header().Set("Content-Language", lang)
		}
		if len(pub.LangHTML) > 0 {
			w.Header().Add("Vary", "Accept-Language")
		}
		writeFoundPayload(w, r, []byte(html))
		return true
	}
	if !setFoundContentType(w, pub.MIME) {
		return true
	}
	writeFoundPayload(w, r, pub.Bytes)
	return true
}

// serveFoundSub writes subresource sub of the page claimed at name. It writes
// nothing and returns false if the page or subresource is missing.
func (s server) serveFoundSub(w http.ResponseWriter, r *http.Request, name, sub string) bool {
	pub, err := s.loadFoundPub(r.Context(), name)
	if err != nil {
		internalError(w, err)
		return true
	}
	if pub == nil {
		return false
	}
	res, ok := pub.Subs[sub]
	if !ok {
		return false
	}
	if !setFoundContentType(w, res.MIME) {
		return true
	}
	writeFoundPayload(w, r, res.Bytes)
	return true
}

// langPref is one entry of an Accept-Language header.
type langPref struct {
	tag string
	q   float64
}

// parseAcceptLanguage returns the header's language ranges ordered by
// preference (stable for equal q, so the header's own order breaks ties).
func parseAcceptLanguage(header string) []langPref {
	var prefs []langPref
	for _, part := range strings.Split(header, ",") {
		fields := strings.Split(strings.TrimSpace(part), ";")
		tag := strings.ToLower(strings.TrimSpace(fields[0]))
		if tag == "" {
			continue
		}
		p := langPref{tag: tag, q: 1}
		for _, f := range fields[1:] {
			if v, ok := strings.CutPrefix(strings.TrimSpace(f), "q="); ok {
				if q, err := strconv.ParseFloat(v, 64); err == nil {
					p.q = q
				}
			}
		}
		prefs = append(prefs, p)
	}
	sort.SliceStable(prefs, func(i, j int) bool { return prefs[i].q > prefs[j].q })
	return prefs
}

// pickFoundLang chooses which language variant of a page to serve: an explicit
// bare-key override (e.g. ?fr) wins, then Accept-Language, then the default
// HTML. It returns the chosen language tag ("" when the default's language is
// undeclared) and the HTML to serve.
func pickFoundLang(pub *foundPub, r *http.Request) (string, string) {
	defLang := strings.ToLower(pub.Lang)
	if len(pub.LangHTML) == 0 {
		return defLang, pub.HTML
	}
	q := r.URL.Query()
	if defLang != "" && q.Has(defLang) {
		return defLang, pub.HTML
	}
	// Sorted for a deterministic pick if several language keys are present.
	tags := make([]string, 0, len(pub.LangHTML))
	for tag := range pub.LangHTML {
		tags = append(tags, tag)
	}
	sort.Strings(tags)
	for _, tag := range tags {
		if q.Has(tag) {
			return tag, pub.LangHTML[tag]
		}
	}
	for _, p := range parseAcceptLanguage(r.Header.Get("Accept-Language")) {
		if p.q <= 0 {
			continue
		}
		if p.tag == "*" || p.tag == defLang {
			break
		}
		if h, ok := pub.LangHTML[p.tag]; ok {
			return p.tag, h
		}
		// Primary-subtag fallback: fr-CA matches fr.
		base, _, _ := strings.Cut(p.tag, "-")
		if base == defLang {
			break
		}
		if h, ok := pub.LangHTML[base]; ok {
			return base, h
		}
	}
	return defLang, pub.HTML
}

// setFoundContentType rejects HTML types: published bytes must not become
// scriptable pages on our origins. Reports whether serving may proceed.
func setFoundContentType(w http.ResponseWriter, m string) bool {
	if m == "" {
		return true
	}
	mediaType, _, _ := mime.ParseMediaType(m)
	if mediaType == "" || strings.HasPrefix(mediaType, "text/html") || strings.HasPrefix(mediaType, "application/xhtml") {
		http.Error(w, "Invalid content type", http.StatusBadRequest)
		return false
	}
	w.Header().Set("Content-Type", m)
	return true
}

func writeFoundPayload(w http.ResponseWriter, r *http.Request, payload []byte) {
	ae := r.Header.Get("Accept-Encoding")
	brotliRequested := strings.Contains(ae, "br")
	gzipRequested := strings.Contains(ae, "gzip")

	// TODO: compression cache?

	if brotliRequested {
		compressed := shared.Brotli(payload)
		if !compressed.Skipped {
			w.Header().Set("Content-Encoding", "br")
			payload = compressed.Data
		}
	} else if gzipRequested {
		compressed := shared.Gzip(payload)
		if !compressed.Skipped {
			w.Header().Set("Content-Encoding", "gzip")
			payload = compressed.Data
		}
	}
	if r := r.Header.Get("Range"); r == "" {
		h := blake3.Sum256(payload)
		w.Header().Set("ETag", `"`+base64.RawURLEncoding.EncodeToString(h[:])+`"`)
	}

	http.ServeContent(w, r, "", time.Now(), bytes.NewReader(payload))
}
