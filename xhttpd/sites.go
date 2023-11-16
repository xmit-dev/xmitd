package main

import (
	"encoding/base64"
	"fmt"
	"github.com/fxamacker/cbor/v2"
	"github.com/google/uuid"
	"github.com/xmit-co/xmit.co/model"
	"github.com/xmit-co/xmit/protocol"
	"log"
	"mime"
	"net/http"
	"path/filepath"
	"strings"
)

func (s server) serveSite(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	domain, err := model.GetDomain(ctx, s.etcd, r.Host)
	if err != nil {
		internalError(w, err)
		return
	}
	if domain == nil {
		http.NotFound(w, r)
		return
	}
	bundles, err := model.GetActiveBundles(ctx, s.etcd, domain.SiteID)
	if err != nil {
		internalError(w, err)
		return
	}
	var nodes []*protocol.Node
	for _, h := range bundles {
		p := fmt.Sprintf("%d/b/%s", domain.SiteID, base64.RawURLEncoding.EncodeToString(h[:]))
		b, err := s.store.Get(ctx, p)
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
	path := strings.Split(r.URL.Path, "/")
	hash, name := findAssetInNodes(nodes, path)
	if hash == nil {
		http.NotFound(w, r)
		return
	}
	if contentType := mime.TypeByExtension(filepath.Ext(name)); contentType != "" {
		w.Header().Set("Content-Type", contentType)
	} else {
		w.Header().Set("Content-Type", "application/octet-stream")
	}
	b, err := s.store.Get(ctx, fmt.Sprintf("%d/p/%s", domain.SiteID, base64.RawURLEncoding.EncodeToString(hash[:])))
	if err != nil {
		internalError(w, err)
		return
	}
	if _, err = w.Write(b); err != nil {
		log.Printf("Failed to write response: %s", err)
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
