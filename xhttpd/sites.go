package main

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"github.com/bradfitz/gomemcache/memcache"
	"github.com/fxamacker/cbor/v2"
	"github.com/google/uuid"
	"github.com/pelletier/go-toml/v2"
	"github.com/xmit-co/xmit.co/encoding"
	"github.com/xmit-co/xmit.co/model"
	"github.com/xmit-co/xmit.co/shared"
	"github.com/xmit-co/xmit/protocol"
	"github.com/zeebo/blake3"
	"go.opentelemetry.io/otel"
	"go.uber.org/zap"
	"mime"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var (
	siteTracer = otel.Tracer("site")
)

type CachedGzip struct {
	Skipped bool   `cbor:"1,keyasint,omitempty"`
	Data    []byte `cbor:"2,keyasint,omitempty"`
}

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

type XmitTOML struct {
	Fallback  string     `toml:"fallback"`
	FourOFour string     `toml:"404"`
	Headers   []Header   `toml:"headers"`
	Redirects []Redirect `toml:"redirects"`
}

func (s server) serveSite(w http.ResponseWriter, r *http.Request) {
	ctx, span := siteTracer.Start(r.Context(), "site")
	defer span.End()
	shared.Logger.Info("serveSite", zap.String("host", r.Host), zap.String("path", r.URL.Path))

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
		redirURL := "https://" + shared.OurDomain + "/signin/" + url.PathEscape("https://"+r.Host+r.URL.Path)
		var sessionKey []byte
		if sessionCookie, err := r.Cookie("xmit"); err == nil {
			sessionKey, err = base64.RawURLEncoding.DecodeString(sessionCookie.Value)
			if err != nil {
				http.Redirect(w, r, redirURL, http.StatusTemporaryRedirect)
				return
			}
		}
		sessionHash := blake3.Sum256(sessionKey)
		session, _, err := model.GetSession(r.Context(), s.etcd, sessionHash)
		if err != nil {
			internalError(w, err)
			return
		}
		if session == nil {
			http.Redirect(w, r, redirURL, http.StatusTemporaryRedirect)
			return
		}
		user, _, err := model.GetUser(r.Context(), s.etcd, session.UserID)
		if err != nil {
			internalError(w, err)
			return
		}
		if user == nil {
			http.Redirect(w, r, redirURL, http.StatusTemporaryRedirect)
			return
		}
		if _, ok := user.Teams[site.TeamID]; !ok {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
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
		b, err := s.store.Get(ictx, p)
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
			cfgBytes, err := s.store.Get(ctx, fmt.Sprintf("%d/p/%s", domain.SiteID, base64.RawURLEncoding.EncodeToString(cfgHash[:])))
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
	contentType := mime.TypeByExtension(filepath.Ext(name))
	if contentType != "" {
		w.Header().Set("Content-Type", contentType)
	} else {
		w.Header().Set("Content-Type", "application/octet-stream")
	}

	gzipRequested := strings.Contains(r.Header.Get("Accept-Encoding"), "gzip")
	b64hash := base64.RawURLEncoding.EncodeToString(hash[:])
	var etag string
	if gzipRequested {
		etag = fmt.Sprintf("\"%sz\"", b64hash)
	} else {
		etag = fmt.Sprintf("\"%s\"", b64hash)
	}

	skipGzip := false
	w.Header().Set("ETag", etag)

	matches := strings.Split(r.Header.Get("If-None-Match"), ", ")
	for _, match := range matches {
		if match == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}

	if gzipRequested {
		c, err := s.cache.Get("z" + b64hash)
		if err == nil {
			var cached CachedGzip
			if err := cbor.Unmarshal(c.Value, &cached); err != nil {
				internalError(w, err)
				return
			}
			if !cached.Skipped {
				w.Header().Set("Content-Encoding", "gzip")
				w.WriteHeader(status)
				http.ServeContent(w, r, name, time.Now(), bytes.NewReader(cached.Data))
				return
			}
			skipGzip = true
		}

		b, err := s.store.Get(ctx, fmt.Sprintf("%d/p/%s", domain.SiteID, b64hash))
		if err != nil {
			internalError(w, err)
			return
		}
		var compressed bytes.Buffer

		if skipGzip {
			w.WriteHeader(status)
			http.ServeContent(w, r, name, time.Now(), bytes.NewReader(b))
			return
		}

		zw := gzip.NewWriter(&compressed)
		if _, err = zw.Write(b); err != nil {
			internalError(w, err)
			return
		}
		if err = zw.Close(); err != nil {
			internalError(w, err)
			return
		}

		if len(compressed.Bytes()) < len(b) {
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(status)
			http.ServeContent(w, r, name, time.Now(), bytes.NewReader(compressed.Bytes()))
			cached := CachedGzip{
				Data: compressed.Bytes(),
			}
			cb, err := encoding.Mode.Marshal(cached)
			if err != nil {
				shared.Logger.Error("Failed to marshal cached gzip", zap.Error(err))
			} else {
				_ = s.cache.Set(&memcache.Item{
					Key:   "z" + b64hash,
					Value: cb,
				})
			}
			return
		}
		w.WriteHeader(status)
		http.ServeContent(w, r, name, time.Now(), bytes.NewReader(b))
		cached := CachedGzip{
			Skipped: true,
		}
		cb, err := encoding.Mode.Marshal(cached)
		if err != nil {
			shared.Logger.Error("Failed to marshal cached gzip", zap.Error(err))
		} else {
			_ = s.cache.Set(&memcache.Item{
				Key:   "z" + b64hash,
				Value: cb,
			})
		}
	} else {
		b, err := s.store.Get(ctx, fmt.Sprintf("%d/p/%s", domain.SiteID, b64hash))
		if err != nil {
			internalError(w, err)
			return
		}
		w.WriteHeader(status)
		http.ServeContent(w, r, name, time.Now(), bytes.NewReader(b))
	}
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

func internalError(w http.ResponseWriter, err error) {
	u := uuid.New()
	shared.Logger.Warn("Internal error", zap.Error(err), zap.String("uuid", u.String()))
	http.Error(w, fmt.Sprintf("Internal error (%v)", u), http.StatusInternalServerError)
}
