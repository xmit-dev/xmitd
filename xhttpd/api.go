package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"github.com/fxamacker/cbor/v2"
	"github.com/klauspost/compress/zstd"
	"github.com/xmit-co/xmit/protocol"
	"github.com/zeebo/blake3"
	"golang.org/x/net/idna"
	"log"
	"net/http"
)

func respondCBORZ(w http.ResponseWriter, v interface{}) error {
	w.Header().Add("Content-Type", "application/cbor+zstd")
	w.Header().Add("Cache-Control", "no-cache")
	z, err := zstd.NewWriter(w)
	defer func() {
		_ = z.Close()
	}()
	if err != nil {
		return err
	}
	return cbor.NewEncoder(z).Encode(v)
}

func (s server) serveAPI(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	dec, err := zstd.NewReader(r.Body)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	defer dec.Close()
	switch r.URL.Path {
	case "/api/cli/0/suggest":
		var req protocol.BundleSuggestRequest
		err := cbor.NewDecoder(dec).Decode(&req)
		if err != nil {
			if err = respondCBORZ(w, protocol.BundleSuggestResponse{
				Response: protocol.Response{
					Errors: []string{err.Error()},
				},
				Present: false,
				Missing: nil,
			}); err != nil {
				log.Printf("Failed to respond (%v)", err)
			}
		}
		dom, err := sanitize(req.Domain)
		if err != nil {
			if err = respondCBORZ(w, protocol.BundleSuggestResponse{
				Response: protocol.Response{
					Errors: []string{err.Error()},
				},
			}); err != nil {
				log.Printf("Failed to respond (%v)", err)
			}
		}
		p := dom + "/b/" + base64.RawURLEncoding.EncodeToString(req.ID[:])
		if !s.store.Has(ctx, p) {
			if err := respondCBORZ(w, protocol.BundleSuggestResponse{
				Response: cannedSuccess,
			}); err != nil {
				log.Printf("Failed to respond (%v)", err)
			}
		}
		missing, err := s.findMissingFromPath(ctx, p, dom)
		if err != nil {
			if err = respondCBORZ(w, protocol.BundleSuggestResponse{
				Response: protocol.Response{
					Errors: []string{err.Error()},
				},
			}); err != nil {
				log.Printf("Failed to respond (%v)", err)
			}
		}
		if err = respondCBORZ(w, protocol.BundleSuggestResponse{
			Response: cannedSuccess,
			Present:  true,
			Missing:  missing,
		}); err != nil {
			log.Printf("Failed to respond (%v)", err)
		}
	case "/api/cli/0/bundle":
		var req protocol.BundleUploadRequest
		err := cbor.NewDecoder(dec).Decode(&req)
		if err != nil {
			if err = respondCBORZ(w, protocol.BundleUploadResponse{
				Response: protocol.Response{
					Errors: []string{err.Error()},
				},
			}); err != nil {
				log.Printf("Failed to respond (%v)", err)
			}
		}
		dom, err := sanitize(req.Domain)
		if err != nil {
			if err = respondCBORZ(w, protocol.BundleUploadResponse{
				Response: protocol.Response{
					Errors: []string{err.Error()},
				},
			}); err != nil {
				log.Printf("Failed to respond (%v)", err)
			}
		}
		b := req.Bundle
		bh := protocol.Hash(blake3.Sum256(b))
		p := dom + "/b/" + base64.RawURLEncoding.EncodeToString(bh[:])
		log.Printf("Uploading bundle (%s)", p)
		if err = s.store.Put(ctx, p, b); err != nil {
			if err = respondCBORZ(w, protocol.BundleUploadResponse{
				Response: protocol.Response{
					Errors: []string{err.Error()},
				},
			}); err != nil {
				log.Printf("Failed to respond (%v)", err)
			}
		}
		missing, err := s.findMissingFromBundle(ctx, b, dom)
		if err != nil {
			if err = respondCBORZ(w, protocol.BundleUploadResponse{
				Response: protocol.Response{
					Errors: []string{err.Error()},
				},
			}); err != nil {
				log.Printf("Failed to respond (%v)", err)
			}
		}
		if err = respondCBORZ(w, protocol.BundleUploadResponse{
			Response: cannedSuccess,
			ID:       bh,
			Missing:  missing,
		}); err != nil {
			log.Printf("Failed to respond (%v)", err)
		}
	case "/api/cli/0/missing":
		var req protocol.MissingUploadRequest
		if err := cbor.NewDecoder(dec).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		dom, err := sanitize(req.Domain)
		if err != nil {
			if err = respondCBORZ(w, protocol.MissingUploadResponse{
				Response: protocol.Response{
					Errors: []string{err.Error()},
				},
			}); err != nil {
				log.Printf("Failed to respond (%v)", err)
			}
		}
		for _, b := range req.Parts {
			h := blake3.Sum256(b)
			p := dom + "/p/" + base64.RawURLEncoding.EncodeToString(h[:])
			if err = s.store.Put(ctx, p, b); err != nil {
				if err = respondCBORZ(w, protocol.MissingUploadResponse{
					Response: protocol.Response{
						Errors: []string{err.Error()},
					},
				}); err != nil {
					log.Printf("Failed to respond (%v)", err)
				}
			}
		}
		if err = respondCBORZ(w, protocol.MissingUploadResponse{
			Response: cannedSuccess,
		}); err != nil {
			log.Printf("Failed to respond (%v)", err)
		}
	case "/api/cli/0/finalize":
		var req protocol.FinalizeUploadRequest
		err := cbor.NewDecoder(dec).Decode(&req)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		// TODO
		err = respondCBORZ(w, protocol.FinalizeUploadResponse{
			Response: protocol.Response{
				Errors: []string{"Not implemented"},
			},
		})
		if err != nil {
			log.Printf("Failed to respond (%v)", err)
		}
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (s server) findMissingFromPath(ctx context.Context, path string, domain string) ([]protocol.Hash, error) {
	b, err := s.store.Get(ctx, path)
	if err != nil {
		return nil, err
	}
	return s.findMissingFromBundle(ctx, b, domain)
}

func (s server) findMissingFromBundle(ctx context.Context, bundle []byte, domain string) ([]protocol.Hash, error) {
	var n protocol.Node
	err := cbor.Unmarshal(bundle, &n)
	if err != nil {
		return nil, err
	}
	var missing []protocol.Hash
	missingTraversal(ctx, s, &n, &missing, domain)
	return missing, nil
}

func missingTraversal(ctx context.Context, s server, p *protocol.Node, res *[]protocol.Hash, domain string) {
	if p.Hash != nil {
		if !s.store.Has(ctx, domain+"/p/"+base64.RawURLEncoding.EncodeToString(p.Hash[:])) {
			*res = append(*res, *p.Hash)
		}
	}
	if p.Children != nil {
		for _, c := range p.Children {
			missingTraversal(ctx, s, c, res, domain)
		}
	}
}

func sanitize(domain string) (s string, e error) {
	s, e = idna.Lookup.ToASCII(domain)
	if e != nil {
		e = fmt.Errorf("invalid domain %s (%v)", domain, e)
	}
	return
}
