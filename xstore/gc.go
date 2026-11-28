package main

import (
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"log"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/xmit-co/xmit/protocol"
	"github.com/xmit-co/xmitd/model"
	"github.com/xmit-co/xmitd/shared"
	"github.com/xmit-co/xmitd/storage"
	"github.com/zeebo/blake3"
	etcdc "go.etcd.io/etcd/client/v3"
	"go.etcd.io/etcd/client/v3/concurrency"
)

type roots struct {
	sites    map[string]bool
	bundles  map[string]struct{}
	messages map[string]struct{}
	active   map[string]bool
}

func newRoots() roots {
	return roots{
		sites: make(map[string]bool), bundles: make(map[string]struct{}),
		messages: make(map[string]struct{}), active: make(map[string]bool),
	}
}

func bundleKey(site string, hash protocol.Hash) string {
	return site + "/b/" + base64.RawURLEncoding.EncodeToString(hash[:])
}

func (r roots) addRecord(key string, value []byte) error {
	if scope, ok := strings.CutPrefix(key, storage.GCActivePrefix); ok {
		scope, _, _ = strings.Cut(scope, "/")
		r.active[scope] = true
		return nil
	}
	parts := strings.Split(key, "/")
	switch {
	case len(parts) == 3 && parts[1] == "s":
		r.sites[parts[2]] = true
	case len(parts) == 5 && parts[1] == "s" && parts[3] == "u":
		var u model.Upload
		if err := cbor.Unmarshal(value, &u); err != nil {
			return err
		}
		r.bundles[bundleKey(parts[2], u.Bundle)] = struct{}{}
	case len(parts) == 3 && parts[1] == "d":
		var d model.Domain
		if err := cbor.Unmarshal(value, &d); err != nil {
			return err
		}
		if d.Bundle != nil {
			r.bundles[bundleKey(strconv.FormatUint(d.SiteID, 10), *d.Bundle)] = struct{}{}
		}
	case len(parts) == 5 && parts[1] == "T" && parts[3] == "m":
		var m model.TicketMessageRef
		if err := cbor.Unmarshal(value, &m); err != nil {
			return err
		}
		r.messages["m/"+base64.RawURLEncoding.EncodeToString(m.ContentHash[:])] = struct{}{}
	}
	return nil
}

// All roots and writer pins must come from the same linearizable snapshot,
// including when a prefix takes several pages or etcd compacts during a run.
func readRoots(ctx context.Context, e etcdc.KV) (roots, int64, error) {
	r := newRoots()
	var rev int64
	for _, prefix := range []string{storage.GCActivePrefix, "/s/", "/d/", "/T/"} {
		start, end := prefix, etcdc.GetPrefixRangeEnd(prefix)
		for {
			resp, err := e.Get(ctx, start, etcdc.WithRange(end), etcdc.WithLimit(512), etcdc.WithRev(rev))
			if err != nil {
				return r, rev, fmt.Errorf("reading %s: %w", prefix, err)
			}
			if rev == 0 {
				rev = resp.Header.Revision
			}
			for _, kv := range resp.Kvs {
				if err := r.addRecord(string(kv.Key), kv.Value); err != nil {
					return r, rev, fmt.Errorf("reading %s: %w", kv.Key, err)
				}
			}
			if !resp.More {
				break
			}
			start = string(resp.Kvs[len(resp.Kvs)-1].Key) + "\x00"
		}
	}
	return r, rev, nil
}

// Only canonical content-addressed keys belong to the collector.
func objectScope(key string) (scope, kind, hash string, ok bool) {
	scope, tail, ok := strings.Cut(key, "/")
	if !ok {
		return "", "", "", false
	}
	if scope == storage.MessageScope {
		kind, hash = scope, tail
	} else {
		id, err := strconv.ParseUint(scope, 10, 64)
		if err != nil || strconv.FormatUint(id, 10) != scope {
			return "", "", "", false
		}
		kind, hash, _ = strings.Cut(tail, "/")
		switch kind {
		case "b", "p", "z", "B":
		default:
			return "", "", "", false
		}
	}
	var h protocol.Hash
	if len(hash) != base64.RawURLEncoding.EncodedLen(len(h)) {
		return "", "", "", false
	}
	n, err := base64.RawURLEncoding.Strict().Decode(h[:], []byte(hash))
	return scope, kind, hash, err == nil && n == len(h)
}

// Each worker owns the mark set for one site. This bounds S3 concurrency
// without locking for every file in a bundle.
type siteMark struct {
	scope   string
	bundles []string
	parts   map[string]struct{}
	err     error
}

var errInvalidBundle = errors.New("invalid bundle")

func (m *siteMark) mark(ctx context.Context, store storage.Storage) error {
	m.parts = make(map[string]struct{})
	for _, key := range m.bundles {
		body, err := store.Get(ctx, key, false)
		if err != nil {
			return fmt.Errorf("reading bundle %s: %w", key, err)
		}
		if bundleKey(m.scope, blake3.Sum256(body)) != key {
			return fmt.Errorf("%w %s: content hash mismatch", errInvalidBundle, key)
		}
		parts, err := storage.BundleParts(body)
		if err != nil {
			return fmt.Errorf("%w %s: %w", errInvalidBundle, key, err)
		}
		for hash := range parts {
			m.parts[base64.RawURLEncoding.EncodeToString(hash[:])] = struct{}{}
		}
	}
	return nil
}

func garbage(ctx context.Context, store storage.Storage, r roots, cutoff time.Time) (map[string][]string, error) {
	infos, err := store.KeyInfosOfPrefix(ctx, "")
	if err != nil {
		return nil, err
	}
	// Serving a preview and downloading an upload both require its site
	// record. Historical metadata can outlive a deleted site.
	bundles := make(map[string]struct{}, len(r.bundles))
	for key := range r.bundles {
		scope, _, _ := strings.Cut(key, "/")
		if r.sites[scope] {
			bundles[key] = struct{}{}
		}
	}
	// A staged manifest can reuse parts much older than the manifest itself.
	for _, info := range infos {
		if info.ModTime.IsZero() || !info.ModTime.Before(cutoff) {
			if _, kind, _, ok := objectScope(info.Key); ok && kind == "b" {
				bundles[info.Key] = struct{}{}
			}
		}
	}
	sites := make(map[string]*siteMark)
	for key := range bundles {
		scope, _, _ := strings.Cut(key, "/")
		if r.active[scope] {
			continue
		}
		if sites[scope] == nil {
			sites[scope] = &siteMark{scope: scope}
		}
		sites[scope].bundles = append(sites[scope].bundles, key)
	}
	log.Printf("Scanned %d bucket objects; checking %d bundle roots across %d idle sites", len(infos), len(bundles), len(sites))
	jobs := make(chan *siteMark)
	var workers sync.WaitGroup
	for range min(8, len(sites)) {
		workers.Go(func() {
			for site := range jobs {
				site.err = site.mark(ctx, store)
			}
		})
	}
	for _, site := range sites {
		jobs <- site
	}
	close(jobs)
	workers.Wait()
	for _, site := range sites {
		if errors.Is(site.err, storage.ErrMissing) || errors.Is(site.err, errInvalidBundle) {
			log.Printf("Skipping all objects for site %s: %v", site.scope, site.err)
		} else if site.err != nil {
			return nil, site.err
		}
	}

	candidates := make(map[string][]string)
	for _, info := range infos {
		if info.ModTime.IsZero() || !info.ModTime.Before(cutoff) {
			continue
		}
		scope, kind, hash, ok := objectScope(info.Key)
		if !ok || r.active[scope] {
			continue
		}
		site := sites[scope]
		if site != nil && site.err != nil {
			continue
		}
		var live bool
		switch kind {
		case "m":
			_, live = r.messages[info.Key]
		case "b":
			_, live = bundles[info.Key]
		default:
			if site != nil {
				_, live = site.parts[hash]
			}
		}
		if !live {
			candidates[scope] = append(candidates[scope], info.Key)
		}
	}
	return candidates, nil
}

func runGC(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("xstore gc", flag.ContinueOnError)
	apply := flags.Bool("apply", false, "delete the reported objects")
	minAge := flags.Duration("min-age", 24*time.Hour, "minimum object age to collect")
	interval := flags.Duration("interval", 0, "minimum time between successful scheduled collections (requires -apply)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *minAge <= 0 || *interval < 0 || (*interval > 0 && !*apply) {
		return fmt.Errorf("usage: xstore gc [-min-age positive-duration] [-apply [-interval duration]]")
	}
	cutoff := time.Now().Add(-*minAge)
	store, err := storage.New(nil)
	if err != nil {
		return err
	}
	e, err := etcdc.New(shared.EtcdConfig)
	if err != nil {
		return err
	}
	defer e.Close()
	if !*apply {
		return collect(ctx, e, store, cutoff, false)
	}
	return collectAsLeader(ctx, e, *interval, func(ctx context.Context) error {
		return collect(ctx, e, store, cutoff, true)
	})
}

func collectAsLeader(ctx context.Context, e *etcdc.Client, interval time.Duration, collect func(context.Context) error) error {
	session, err := concurrency.NewSession(e, concurrency.WithContext(ctx))
	if err != nil {
		return err
	}
	defer session.Close()
	ctx = session.Ctx()
	lock := concurrency.NewMutex(session, "/storage-gc/leader")
	if err := lock.TryLock(ctx); errors.Is(err, concurrency.ErrLocked) {
		log.Print("Another host is collecting")
		return nil
	} else if err != nil {
		return err
	}
	const completed = "/storage-gc/last-success"
	if interval > 0 {
		last, err := e.Get(ctx, completed)
		if err != nil {
			return err
		}
		if len(last.Kvs) != 0 {
			at, err := time.Parse(time.RFC3339Nano, string(last.Kvs[0].Value))
			if err != nil {
				return fmt.Errorf("reading last collection time: %w", err)
			}
			if time.Since(at) < interval {
				log.Printf("Last successful collection at %s, skipping", at)
				return nil
			}
		}
	}
	if err := collect(ctx); err != nil {
		return err
	}
	res, err := e.Txn(ctx).If(lock.IsOwner()).Then(etcdc.OpPut(completed, time.Now().UTC().Format(time.RFC3339Nano))).Commit()
	if err == nil && !res.Succeeded {
		return fmt.Errorf("lost collector leadership before recording completion")
	}
	return err
}

func collect(ctx context.Context, e *etcdc.Client, store storage.Storage, cutoff time.Time, apply bool) error {
	r, rev, err := readRoots(ctx, e)
	if err != nil {
		return err
	}
	log.Printf("Read metadata at etcd revision %d: %d bundle roots, %d message bodies", rev, len(r.bundles), len(r.messages))
	candidates, err := garbage(ctx, store, r, cutoff)
	if err != nil {
		return err
	}
	var found, deleted int
	for _, scope := range slices.Sorted(maps.Keys(candidates)) {
		keys := candidates[scope]
		found += len(keys)
		if !apply {
			for _, key := range keys {
				fmt.Println(key)
			}
			continue
		}
		var manifests, blobs []string
		for _, key := range keys {
			if strings.HasPrefix(key, scope+"/b/") {
				manifests = append(manifests, key)
			} else {
				blobs = append(blobs, key)
			}
		}
		// Finish manifests first so a partial sweep cannot offer a collected
		// manifest for reuse. Let publishers claim the namespace between batches.
		before := deleted
	sweep:
		for _, group := range [][]string{manifests, blobs} {
			for batch := range slices.Chunk(group, 1000) {
				ok, err := storage.SweepIfIdle(ctx, e, scope, rev, func(ctx context.Context) error { return storage.DeleteKeys(ctx, store, batch) })
				if err != nil {
					return fmt.Errorf("sweeping %s: %w", scope, err)
				}
				if !ok {
					log.Printf("Skipping %s due to concurrent activity", scope)
					break sweep
				}
				deleted += len(batch)
			}
		}
		if deleted > before {
			log.Printf("Deleted %d objects from %s", deleted-before, scope)
		}
	}
	log.Printf("%d candidates, %d deleted, %d active namespaces excluded", found, deleted, len(r.active))
	return nil
}
