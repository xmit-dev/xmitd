package main

import (
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/xmit-co/xmit/protocol"
	"github.com/xmit-co/xmitd/model"
	"github.com/xmit-co/xmitd/storage"
	"github.com/zeebo/blake3"
)

type inventory struct {
	storage.Storage
	infos   []storage.KeyInfo
	bodies  map[string][]byte
	listErr error
}

func (s inventory) KeyInfosOfPrefix(_ context.Context, prefix string) ([]storage.KeyInfo, error) {
	if prefix != "" {
		panic("expected whole bucket listing")
	}
	return s.infos, s.listErr
}

func (s inventory) Get(_ context.Context, key string, cacheable bool) ([]byte, error) {
	if cacheable {
		panic("expected authoritative bundle read")
	}
	if body, ok := s.bodies[key]; ok {
		return body, nil
	}
	return nil, storage.ErrMissing
}

func encode(t *testing.T, v any) []byte {
	t.Helper()
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestGarbage(t *testing.T) {
	cutoff := time.Now()
	old := cutoff.Add(-time.Hour)
	store := inventory{bodies: map[string][]byte{}}
	refs := newRoots()
	add := func(key string, at time.Time) {
		store.infos = append(store.infos, storage.KeyInfo{Key: key, ModTime: at})
	}
	bundle := func(name string, at time.Time, h protocol.Hash) protocol.Hash {
		tree := protocol.Node{Children: map[string]*protocol.Node{"dir": {Children: map[string]*protocol.Node{name: {Hash: &h}}}}}
		b := encode(t, tree)
		id := blake3.Sum256(b)
		key := bundleKey("0", id)
		add(key, at)
		store.bodies[key] = b
		return id
	}
	record := func(key string, v any) {
		t.Helper()
		if err := refs.addRecord(key, encode(t, v)); err != nil {
			t.Fatal(err)
		}
	}
	uploaded, preview, staged := protocol.Hash{1}, protocol.Hash{2}, protocol.Hash{3}
	record("/s/0", model.Site{})
	record("/s/0/u/7", model.Upload{Bundle: bundle("upload", old, uploaded)})
	pinned := bundle("preview", old, preview)
	record("/d/1.0.example", model.Domain{Bundle: &pinned})
	record("/d/example", model.Domain{})
	bundle("staged", cutoff, staged)
	obsolete := bundle("old", old, uploaded) // shares its only part with the upload
	for _, h := range []protocol.Hash{uploaded, preview, staged} {
		for _, kind := range []string{"p", "z", "B"} {
			add("0/"+kind+"/"+base64.RawURLEncoding.EncodeToString(h[:]), old)
		}
	}
	id := base64.RawURLEncoding.EncodeToString(uploaded[:])
	record("/T/1/m/7", model.TicketMessageRef{ContentHash: uploaded})
	add("m/"+id, old)
	msg := "m/" + base64.RawURLEncoding.EncodeToString(preview[:])
	add(msg, old)
	// The same part hash under a deleted site has independent ownership.
	record("/d/deleted.example", model.Domain{SiteID: 10, Bundle: &uploaded})
	record("/s/10/u/1", model.Upload{Bundle: uploaded})
	for _, kind := range []string{"p", "z", "B"} {
		add("10/"+kind+"/"+id, old)
	}
	add("10/b/"+id, old)
	add("7/p/"+id, cutoff)
	add("6/p/"+id, time.Time{})
	record(storage.GCActivePrefix+"3/lease", nil)
	add("3/p/"+id, old)
	for _, key := range []string{"F/name/pub", "d/name", "0pw/" + id, "01/p/" + id, "0/x/" + id, "0/p/short", "m/sub/" + id, "0/p/" + id + "/extra"} {
		add(key, old)
	}

	got, err := garbage(t.Context(), store, refs, cutoff)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"0":  {bundleKey("0", obsolete)},
		"10": {"10/p/" + id, "10/z/" + id, "10/B/" + id, "10/b/" + id},
		"m":  {msg},
	}
	if len(got) != len(want) {
		t.Fatalf("unexpected candidate scopes: %v", got)
	}
	for scope, keys := range want {
		if !slices.Equal(got[scope], keys) {
			t.Errorf("candidates for %s = %v, want %v", scope, got[scope], keys)
		}
	}
}

func TestIncompleteMarkProtectsAffectedObjects(t *testing.T) {
	for _, tc := range []struct {
		name               string
		body               []byte
		missing, wrongHash bool
		listErr            error
	}{
		{name: "missing bundle", missing: true},
		{name: "invalid CBOR", body: []byte{0xff}},
		{name: "null node", body: encode(t, protocol.Node{Children: map[string]*protocol.Node{"bad": nil}})},
		{name: "wrong content", body: encode(t, protocol.Node{}), wrongHash: true},
		{name: "incomplete listing", listErr: errors.New("pagination failed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRoots()
			r.sites["1"] = true
			key := bundleKey("1", blake3.Sum256(tc.body))
			r.bundles[key] = struct{}{}
			hash := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
			msg := "m/" + hash
			s := inventory{bodies: map[string][]byte{}, listErr: tc.listErr,
				infos: []storage.KeyInfo{{Key: msg, ModTime: time.Unix(1, 0)}, {Key: "1/p/" + hash, ModTime: time.Unix(1, 0)}},
			}
			if !tc.missing {
				s.bodies[key] = tc.body
			}
			if tc.wrongHash {
				s.bodies[key] = []byte{0xa1}
			}
			got, err := garbage(t.Context(), s, r, time.Now())
			if tc.listErr != nil {
				if err == nil || got != nil {
					t.Fatalf("incomplete listing produced %v, %v", got, err)
				}
				return
			}
			if err != nil || len(got) != 1 || !slices.Equal(got["m"], []string{msg}) {
				t.Fatalf("got plan %v, error %v", got, err)
			}
		})
	}
}
