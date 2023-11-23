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
	"github.com/xmit-co/xmit.co/model"
	"github.com/xmit-co/xmit/protocol"
	"go.opentelemetry.io/otel"
	"log"
	"mime"
	"net/http"
	"path/filepath"
	"strings"
)

var (
	siteTracer = otel.Tracer("site")
)

type CachedGzip struct {
	Skipped bool   `cbor:"1,keyasint,omitempty"`
	Data    []byte `cbor:"2,keyasint,omitempty"`
}

type XmitTOML struct {
	Fallback  string `toml:"fallback"`
	FourOFour string `toml:"404"`
}

func (s server) serveSite(w http.ResponseWriter, r *http.Request) {
	ctx, span := siteTracer.Start(r.Context(), "site")
	defer span.End()

	ictx, ispan := siteTracer.Start(ctx, "domain")
	domain, err := model.GetDomain(ictx, s.etcd, r.Host)
	if err != nil {
		internalError(w, err)
		return
	}
	ispan.End()

	if domain == nil {
		http.NotFound(w, r)
		return
	}

	ictx, ispan = siteTracer.Start(ctx, "bundles")
	var bundles []protocol.Hash
	if domain.Bundle != nil {
		bundles = []protocol.Hash{*domain.Bundle}
	} else {
		bundles, err = model.GetActiveBundles(ictx, s.etcd, domain.SiteID)
		if err != nil {
			internalError(w, err)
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
	cfgHash, _ := findAssetInNodes(nodes[:1], []string{"xmit.toml"})
	if cfgHash != nil {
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
	var hash *protocol.Hash
	var name string
	p := strings.Trim(r.URL.Path, "/")
	if p != "xmit.toml" {
		hash, name = findAssetInNodes(nodes, strings.Split(p, "/"))
	}
	if hash == nil && cfg.Fallback != "" {
		hash, name = findAssetInNodes(nodes, strings.Split(cfg.Fallback, "/"))
	}
	if hash == nil && cfg.FourOFour != "" {
		hash, name = findAssetInNodes(nodes, strings.Split(cfg.FourOFour, "/"))
		w.WriteHeader(http.StatusNotFound)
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

	b64hash := base64.RawURLEncoding.EncodeToString(hash[:])
	etag := fmt.Sprintf("\"%s\"", b64hash)
	w.Header().Set("ETag", etag)

	matches := strings.Split(r.Header.Get("If-None-Match"), ", ")
	for _, match := range matches {
		if match == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}

	skipGzip := false

	if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		c, err := s.cache.Get("z" + b64hash)
		if err == nil {
			var cached CachedGzip
			if err := cbor.Unmarshal(c.Value, &cached); err != nil {
				internalError(w, err)
				return
			}
			if !cached.Skipped {
				w.Header().Set("Content-Encoding", "gzip")
				if _, err = w.Write(cached.Data); err != nil {
					log.Printf("Failed to write response: %s", err)
				}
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
			if _, err = w.Write(b); err != nil {
				log.Printf("Failed to write response: %s", err)
			}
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
			if _, err = w.Write(compressed.Bytes()); err != nil {
				log.Printf("Failed to write response: %s", err)
			}
			cached := CachedGzip{
				Data: compressed.Bytes(),
			}
			cb, err := cbor.Marshal(cached)
			if err != nil {
				log.Printf("Failed to marshal cached gzip: %s", err)
			} else {
				_ = s.cache.Set(&memcache.Item{
					Key:   "z" + b64hash,
					Value: cb,
				})
			}
			return
		}
		if _, err = w.Write(b); err != nil {
			log.Printf("Failed to write response: %s", err)
		}
		cached := CachedGzip{
			Skipped: true,
		}
		cb, err := cbor.Marshal(cached)
		if err != nil {
			log.Printf("Failed to marshal cached gzip: %s", err)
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
		if _, err = w.Write(b); err != nil {
			log.Printf("Failed to write response: %s", err)
		}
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
				break search
			}
		}
		if candidate.Hash == nil {
			if index, ok := candidate.Children["index.html"]; ok {
				return index.Hash, "index.html"
			}
		}
		return candidate.Hash, lastPart
	}
	return nil, ""
}

func internalError(w http.ResponseWriter, err error) {
	u := uuid.New()
	log.Printf("Internal error %v: %v", u, err)
	http.Error(w, fmt.Sprintf("Internal error (%v)", u), http.StatusInternalServerError)
}
