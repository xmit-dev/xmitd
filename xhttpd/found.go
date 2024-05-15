package main

import (
	"bytes"
	"errors"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/fxamacker/cbor/v2"
	"golang.org/x/crypto/nacl/sign"
	"net/http"
	"net/url"
	"time"
)

type foundRequest struct {
	_      struct{} `cbor:",toarray"`
	Code   uint8
	PubKey [32]byte
	Signed []byte
}

type foundPub struct {
	HTML string `cbor:"html"`
}

type foundUpdatePayload struct {
	_         struct{} `cbor:",toarray"`
	Timestamp time.Time
	Path      string
	Priv      []byte
	Pub       foundPub
}

type foundGetPayload struct {
	_         struct{} `cbor:",toarray"`
	Timestamp time.Time
	Path      string
}

// TODO: timestamps!
func (s server) serveFound(w http.ResponseWriter, r *http.Request) {
	reader := http.MaxBytesReader(w, r.Body, 1024*1024)
	var req foundRequest
	if err := cbor.NewDecoder(reader).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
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
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		pathPrefix := "F/" + url.PathEscape(update.Path)
		keyPath := pathPrefix + "/key"
		pubKey, err := s.store.Get(r.Context(), keyPath, false)
		if err != nil {
			var e *awshttp.ResponseError
			if errors.As(err, &e) {
				if e.HTTPStatusCode() == http.StatusNotFound {
					if err := s.store.Put(r.Context(), keyPath, req.PubKey[:]); err != nil {
						internalError(w, err)
						return
					}
				} else {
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
		if err := s.store.Put(r.Context(), pathPrefix+"/priv", update.Priv); err != nil {
			internalError(w, err)
			return
		}
		if err := s.store.Put(r.Context(), pathPrefix+"/html", []byte(update.Pub.HTML)); err != nil {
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
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		pathPrefix := "F/" + url.PathEscape(get.Path)
		keyPath := pathPrefix + "/key"
		pubKey, err := s.store.Get(r.Context(), keyPath, false)
		if err != nil {
			var e *awshttp.ResponseError
			if errors.As(err, &e) && e.HTTPStatusCode() == http.StatusNotFound {
				http.Error(w, "Not found", http.StatusNotFound)
			} else {
				internalError(w, err)
			}
			return
		}
		if !bytes.Equal(pubKey, req.PubKey[:]) {
			http.Error(w, "Invalid public key", http.StatusForbidden)
			return
		}
		priv, err := s.store.Get(r.Context(), pathPrefix+"/priv", false)
		if err != nil {
			internalError(w, err)
			return
		}
		if _, err := w.Write(priv); err != nil {
			internalError(w, err)
		}
		return
	default:
		http.Error(w, "Invalid code", http.StatusBadRequest)
	}
}
