package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/google/uuid"
	"github.com/pelletier/go-toml/v2"
	"github.com/xmit-co/xmit.co/model"
	"github.com/xmit-co/xmit.co/shared"
	"github.com/xmit-co/xmit/protocol"
	"go.opentelemetry.io/otel"
	"go.uber.org/zap"
)

var (
	siteTracer     = otel.Tracer("site")
	bundleQueryPat = regexp.MustCompile("^:([0-9a-f]{64}):(.*)")
)

type Redirect struct {
	From      string `toml:"from"`
	To        string `toml:"to"`
	Permanent bool   `toml:"permanent"`
}

type Header struct {
	Name  string  `toml:"name"`
	Value *string `toml:"value"`
	On    *string `toml:"on"`
}

type Form struct {
	From string `toml:"from"`
	To   string `toml:"to"`
	Then string `toml:"then"`
}

type XmitTOML struct {
	Fallback  string     `toml:"fallback"`
	FourOFour string     `toml:"404"`
	Headers   []Header   `toml:"headers"`
	Redirects []Redirect `toml:"redirects"`
	Forms     []Form     `toml:"forms"`
}

func (s server) serveSite(w http.ResponseWriter, r *http.Request) {
	ctx, span := siteTracer.Start(r.Context(), "site")
	defer span.End()
	shared.Logger.Info("serveSite", zap.String("host", r.Host), zap.String("path", r.URL.Path), zap.String("client", r.RemoteAddr), zap.Any("headers", r.Header))

	ictx, ispan := siteTracer.Start(ctx, "domain")
	domain, _, err := model.GetDomain(ictx, s.etcd, strings.SplitN(r.Host, ":", 2)[0])
	if err != nil {
		internalError(w, err)
		ispan.End()
		return
	}
	ispan.End()

	if domain == nil {
		if strings.HasPrefix(r.Host, "www.") {
			http.Redirect(w, r, "https://"+r.Host[4:]+r.URL.Path, http.StatusMovedPermanently)
			return
		}
		http.NotFound(w, r)
		return
	}

	ictx, ispan = siteTracer.Start(ctx, "site")
	site, _, err := model.GetSite(ictx, s.etcd, domain.SiteID)
	if err != nil {
		internalError(w, err)
		ispan.End()
		return
	}
	ispan.End()

	if site == nil {
		http.NotFound(w, r)
		return
	}

	if site.Settings.Password != "" {
		_, pass, ok := r.BasicAuth()
		if !ok {
			w.Header().Set("WWW-Authenticate", "Basic")
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		if pass != site.Settings.Password {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
	}

	// Specific bundle requested -> xmit.co auth required
	if domain.Bundle != nil {
		if inURL := bundleQueryPat.FindStringSubmatch(r.URL.RawQuery); inURL != nil {
			offeredBundle, err := hex.DecodeString(inURL[1])
			if err == nil && bytes.Equal(domain.Bundle[:], offeredBundle) {
				http.SetCookie(w, &http.Cookie{
					Name:     "bundle",
					Value:    inURL[1],
					Domain:   r.Host,
					Path:     "/",
					Secure:   true,
					HttpOnly: true,
				})
				r.URL.RawQuery = inURL[2]
				http.Redirect(w, r, r.URL.String(), http.StatusFound)
				return
			} else {
				http.Error(w, "Invalid bundle ID", http.StatusBadRequest)
				return
			}
		}
		authorized := false
		if bundleCookie, err := r.Cookie("bundle"); err == nil {
			offeredBundle, err := hex.DecodeString(bundleCookie.Value)
			if err == nil && bytes.Equal(domain.Bundle[:], offeredBundle) {
				authorized = true
			}
		}
		if !authorized {
			http.Redirect(w, r, "https://"+shared.OurDomain+"/signin/"+url.PathEscape("https://"+r.Host+r.URL.String()), http.StatusTemporaryRedirect)
			return
		}
	}

	ictx, ispan = siteTracer.Start(ctx, "bundles")
	var bundles []protocol.Hash
	if domain.Bundle != nil {
		bundles = []protocol.Hash{*domain.Bundle}
	} else {
		bundles, err = model.GetActiveBundles(ictx, s.etcd, domain.SiteID)
		if err != nil {
			internalError(w, err)
			ispan.End()
			return
		}
	}
	ispan.End()

	ictx, ispan = siteTracer.Start(ctx, "nodes")
	var nodes []*protocol.Node
	for _, h := range bundles {
		p := fmt.Sprintf("%d/b/%s", domain.SiteID, base64.RawURLEncoding.EncodeToString(h[:]))
		b, err := s.store.Get(ictx, p, true)
		if err != nil {
			internalError(w, err)
			return
		}
		var node protocol.Node
		if err := cbor.Unmarshal(b, &node); err != nil {
			internalError(w, err)
			return
		}
		nodes = append(nodes, &node)
	}
	ispan.End()

	cfg := XmitTOML{}
	if len(nodes) > 0 {
		if cfgHash, _ := findAssetInNodes(nodes[:1], []string{"xmit.toml"}); cfgHash != nil {
			cfgBytes, err := s.store.Get(ctx, fmt.Sprintf("%d/p/%s", domain.SiteID, base64.RawURLEncoding.EncodeToString(cfgHash[:])), true)
			if err != nil {
				internalError(w, err)
				return
			}
			if err := toml.Unmarshal(cfgBytes, &cfg); err != nil {
				internalError(w, err)
				return
			}
		}
	}

	for _, header := range cfg.Headers {
		apply := false
		if header.On == nil {
			apply = true
		} else {
			re, err := regexp.Compile(*header.On)
			if err != nil {
				continue
			}
			apply = re.MatchString(r.URL.Path)
		}
		if apply {
			if header.Value == nil {
				w.Header().Del(header.Name)
			} else {
				w.Header().Set(header.Name, *header.Value)
			}
		}
	}

	if r.Method == http.MethodPost {
		for _, form := range cfg.Forms {
			if form.From == r.URL.Path {
				if err := sendFormByMail(r, form.To); err != nil {
					internalError(w, err)
					return
				}
				http.Redirect(w, r, form.Then, http.StatusSeeOther)
				return
			}
		}
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var hash *protocol.Hash
	var name string
	status := http.StatusOK

	p := strings.Trim(r.URL.Path, "/")
	if p != "xmit.toml" {
		hash, name = findAssetInNodes(nodes, strings.Split(p, "/"))
	}
	if hash == nil {
		hash, name = findAssetInNodes(nodes, strings.Split(p+".html", "/"))
	}
	if hash == nil {
		for _, redirect := range cfg.Redirects {
			from, err := regexp.Compile(redirect.From)
			if err != nil {
				continue
			}
			if from.MatchString(r.URL.Path) {
				to := from.ReplaceAllString(r.URL.Path, redirect.To)
				code := http.StatusTemporaryRedirect
				if redirect.Permanent {
					code = http.StatusMovedPermanently
				}
				http.Redirect(w, r, to, code)
				return
			}
		}
	}
	if hash == nil && cfg.Fallback != "" {
		hash, name = findAssetInNodes(nodes, strings.Split(cfg.Fallback, "/"))
	}
	if hash == nil && cfg.FourOFour != "" {
		hash, name = findAssetInNodes(nodes, strings.Split(cfg.FourOFour, "/"))
		status = http.StatusNotFound
	}
	if hash == nil {
		http.NotFound(w, r)
		return
	}

	acceptEncoding := strings.Split(r.Header.Get("Accept-Encoding"), ", ")
	brotliRequested := slices.Contains(acceptEncoding, "br")
	gzipRequested := slices.Contains(acceptEncoding, "gzip")
	identityRequested := slices.Contains(acceptEncoding, "identity")
	var etag string
	if brotliRequested {
		etag = etag + "b"
	}
	if gzipRequested {
		etag = etag + "z"
	}
	if identityRequested {
		etag = etag + "p"
	}
	b64hash := base64.RawURLEncoding.EncodeToString(hash[:])
	etag = etag + b64hash
	w.Header().Set("ETag", etag)

	if brotliRequested {
		b, err := s.store.Get(ctx, fmt.Sprintf("%d/B/%s", domain.SiteID, b64hash), true)
		if err == nil {
			var compressed shared.PersistedCompression
			if err := cbor.Unmarshal(b, &compressed); err == nil {
				if !compressed.Skipped {
					w.Header().Set("Content-Encoding", "br")
					if status != http.StatusOK {
						w.WriteHeader(status)
					}
					http.ServeContent(w, r, name, time.Now(), bytes.NewReader(compressed.Data))
					return
				}
			}
		}
	}

	if gzipRequested {
		b, err := s.store.Get(ctx, fmt.Sprintf("%d/z/%s", domain.SiteID, b64hash), true)
		if err == nil {
			var compressed shared.PersistedCompression
			if err := cbor.Unmarshal(b, &compressed); err == nil {
				if !compressed.Skipped {
					w.Header().Set("Content-Encoding", "gzip")
					if status != http.StatusOK {
						w.WriteHeader(status)
					}
					http.ServeContent(w, r, name, time.Now(), bytes.NewReader(compressed.Data))
					return
				}
			}
		}
	}

	b, err := s.store.Get(ctx, fmt.Sprintf("%d/p/%s", domain.SiteID, b64hash), true)
	if err != nil {
		internalError(w, err)
		return
	}
	if status != http.StatusOK {
		w.WriteHeader(status)
	}
	http.ServeContent(w, r, name, time.Now(), bytes.NewReader(b))
}

func findAssetInNodes(nodes []*protocol.Node, path []string) (*protocol.Hash, string) {
search:
	for _, candidate := range nodes {
		var lastPart string
		for _, part := range path {
			if part == "" {
				continue
			}
			lastPart = part
			if child, ok := candidate.Children[part]; ok {
				candidate = child
			} else {
				continue search
			}
		}
		if candidate.Hash == nil {
			if index, ok := candidate.Children["index.html"]; ok {
				return index.Hash, "index.html"
			}
		} else {
			return candidate.Hash, lastPart
		}
	}
	return nil, ""
}

func sendFormByMail(r *http.Request, to string) error {
	r.ParseForm()
	replyTo := r.Form.Get("email")
	_, err := mail.ParseAddress(replyTo)
	var from string
	if err != nil {
		replyTo = "noreply@forms.xmit.co"
		from = "noreply@forms.xmit.co"
	} else {
		from = strings.Replace(replyTo, "@", ".", 1) + "@forms.xmit.co"
	}
	fromName := r.Form.Get("name")
	if fromName == "" {
		fromName = r.Host
	}
	subject := r.Form.Get("subject")
	if subject == "" {
		subject = "Form submission"
	}
	subject = fmt.Sprintf("[%s] %s", r.Host, subject)
	var body strings.Builder
	printed := false
	for k, v := range r.Form {
		if k == "email" || k == "name" || k == "subject" || k == "message" {
			continue
		}
		if !printed {
			body.WriteString("---\n")
			printed = true
		}
		for len(v) >= 1 {
			body.WriteString(k)
			body.WriteString(": ")
			body.WriteString(strings.ReplaceAll(v[0], "\n", "\r\n"))
			body.WriteString("\r\n")
			v = v[1:]
		}
	}
	if printed {
		body.WriteString("---\n")
	}

	body.WriteString(r.Form.Get("message"))

	return smtp.SendMail("localhost:25", nil, replyTo, []string{to}, []byte(fmt.Sprintf("From: %s <%s>\r\nReply-To: %s <%s>\r\nTo: %s\r\nSubject: %s\r\n\r\n%s", fromName, from, fromName, replyTo, to, subject, body.String())))
}

func internalError(w http.ResponseWriter, err error) {
	u := uuid.New()
	shared.Logger.Warn("Internal error", zap.Error(err), zap.String("uuid", u.String()))
	http.Error(w, fmt.Sprintf("Internal error (%v)", u), http.StatusInternalServerError)
}
