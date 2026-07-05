package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"github.com/fxamacker/cbor/v2"
	"github.com/xmit-co/xmitd/shared"
	"github.com/xmit-co/xmitd/storage"
	"github.com/zeebo/blake3"
	"go.uber.org/zap"
	"golang.org/x/crypto/nacl/sign"
	"html"
	"math"
	"mime"
	"net/http"
	"net/url"
	"path"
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

func (s server) serveBeFound(w http.ResponseWriter, r *http.Request) {
	reader := http.MaxBytesReader(w, r.Body, 1152*1024) // 1MB and then some
	var req foundRequest
	if err := cbor.NewDecoder(reader).Decode(&req); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}
	_ = reader.Close()

	switch req.Code {
	case 1:
		// Verify signature
		destination := make([]byte, 0, len(req.Signed)-sign.Overhead)
		payload, ok := sign.Open(destination, req.Signed, &req.PubKey)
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
		destination := make([]byte, 0, len(req.Signed)-sign.Overhead)
		payload, ok := sign.Open(destination, req.Signed, &req.PubKey)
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
		destination := make([]byte, 0, len(req.Signed)-sign.Overhead)
		payload, ok := sign.Open(destination, req.Signed, &req.PubKey)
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
	default:
		http.Error(w, "Invalid code", http.StatusBadRequest)
	}
}

func (s server) serveFound(w http.ResponseWriter, r *http.Request) {
	shared.Logger.Info("serveFound", zap.String("path", r.URL.Path))
	// Reserved paths take precedence over claimed entries.
	switch r.URL.Path {
	case "/robots.txt":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = fmt.Fprintf(w, "User-agent: *\nAllow: /\n\nSitemap: https://%s/sitemap.xml\n", shared.FoundDomain)
		return
	case "/sitemap.xml":
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = fmt.Fprintf(w,
			`<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://%s/</loc></url></urlset>`,
			shared.FoundDomain)
		return
	}
	w.Header().Set("Cache-Control", "no-cache")
	stored, err := s.store.Get(r.Context(), path.Join("F", url.PathEscape(r.URL.Path[1:]), "pub"), false)
	if err != nil {
		if err == storage.ErrMissing {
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
		} else {
			internalError(w, err)
		}
		return
	}
	var pub foundPub
	if err := cbor.Unmarshal(stored, &pub); err != nil {
		internalError(w, err)
		return
	}
	if pub.Redir != "" {
		u, err := url.Parse(pub.Redir)
		if err != nil || (u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https") {
			http.Error(w, "Invalid redirect", http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, pub.Redir, http.StatusFound)
		return
	}

	var payload []byte
	if pub.HTML != "" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		payload = []byte(pub.HTML)
	} else {
		if pub.MIME != "" {
			mediaType, _, _ := mime.ParseMediaType(pub.MIME)
			if mediaType == "" || strings.HasPrefix(mediaType, "text/html") || strings.HasPrefix(mediaType, "application/xhtml") {
				http.Error(w, "Invalid content type", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", pub.MIME)
		}
		payload = pub.Bytes
	}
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
