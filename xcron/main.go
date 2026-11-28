package main

import (
	"context"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"

	"github.com/fxamacker/cbor/v2"
	"github.com/xmit-co/xmitd/encoding"
	"github.com/xmit-co/xmitd/model"
	"github.com/xmit-co/xmitd/shared"
	etcdc "go.etcd.io/etcd/client/v3"
)

const keptLaunches = 20

type siteHistory struct {
	site     *model.Site
	revision int64
	launches []model.Launch
	uploads  map[uint64]bool
}

func main() {
	e, err := etcdc.New(shared.EtcdConfig)
	if err != nil {
		log.Fatal(err)
	}
	defer e.Close()
	if err := clean(context.Background(), e); err != nil {
		log.Fatal(err)
	}
}

func clean(ctx context.Context, e *etcdc.Client) error {
	rows, err := e.Get(ctx, "/s/", etcdc.WithPrefix())
	if err != nil {
		return err
	}
	sites := make(map[uint64]*siteHistory)
	for _, kv := range rows.Kvs {
		parts := strings.Split(string(kv.Key), "/")
		id, err := strconv.ParseUint(parts[2], 10, 64)
		if err != nil {
			continue
		}
		h := sites[id]
		if h == nil {
			h = &siteHistory{uploads: make(map[uint64]bool)}
			sites[id] = h
		}
		switch {
		case len(parts) == 3:
			if err := cbor.Unmarshal(kv.Value, &h.site); err != nil {
				return fmt.Errorf("reading %s: %w", kv.Key, err)
			}
			h.revision = kv.ModRevision
		case len(parts) == 5 && parts[3] == "u":
			uploadID, err := strconv.ParseUint(parts[4], 10, 64)
			if err != nil {
				return fmt.Errorf("invalid upload key %s: %w", kv.Key, err)
			}
			h.uploads[uploadID] = true
		case len(parts) == 5 && parts[3] == "l":
			var l model.Launch
			if err := cbor.Unmarshal(kv.Value, &l); err != nil {
				return fmt.Errorf("reading %s: %w", kv.Key, err)
			}
			h.launches = append(h.launches, l)
		}
	}
	for id, h := range sites {
		if h.site == nil {
			key := model.SiteKey(id)
			if _, err := e.Txn(ctx).If(etcdc.Compare(etcdc.Version(key), "=", 0)).Then(etcdc.OpDelete(key+"/", etcdc.WithPrefix())).Commit(); err != nil {
				return err
			}
			continue
		}
		if err := prune(ctx, e, id, h); err != nil {
			return err
		}
	}
	return cleanPreviews(ctx, e, sites)
}

// The upload, its preview and certificate expire together only after the last
// retained launch releases it. Keep transactions below etcd's default 128 ops.
func prune(ctx context.Context, e *etcdc.Client, id uint64, h *siteHistory) error {
	launches := h.launches
	if len(launches) <= keptLaunches {
		return nil
	}
	sort.Slice(launches, func(i, j int) bool { return launches[i].ID > launches[j].ID })
	uses := make(map[uint64]int)
	for _, l := range launches {
		uses[l.UploadID]++
	}
	for len(launches) > keptLaunches {
		cut := max(keptLaunches, len(launches)-24)
		var ops []etcdc.Op
		for _, l := range launches[cut:] {
			delete(h.site.Launches, l.ID)
			ops = append(ops, etcdc.OpDelete(model.LaunchKey(id, l.ID)))
			uses[l.UploadID]--
			if l.UploadID != 0 && uses[l.UploadID] == 0 {
				delete(h.site.Uploads, l.UploadID)
				delete(h.uploads, l.UploadID)
				retire, err := model.RetireUploadOps(ctx, e, id, l.UploadID)
				if err != nil {
					return err
				}
				ops = append(ops, retire...)
			}
		}
		b, err := encoding.Mode.Marshal(h.site)
		if err != nil {
			return err
		}
		key := model.SiteKey(id)
		ops = append(ops, etcdc.OpPut(key, string(b)))
		tx, err := e.Txn(ctx).If(etcdc.Compare(etcdc.ModRevision(key), "=", h.revision)).Then(ops...).Commit()
		if err != nil {
			return fmt.Errorf("pruning site %d: %w", id, err)
		}
		if !tx.Succeeded {
			log.Printf("Site %d changed; deferring remaining pruning", id)
			return nil
		}
		h.revision = tx.Header.Revision
		launches = launches[:cut]
	}
	return nil
}

// Only generated preview records are owned by the upload lifecycle. Check
// ownership again in the deletion transaction in case a domain was remapped.
func previewUpload(key string, d model.Domain) (uint64, bool) {
	if d.Bundle == nil || d.Found != "" {
		return 0, false
	}
	name := strings.TrimPrefix(key, "/d/")
	first, _, _ := strings.Cut(name, ".")
	id, err := strconv.ParseUint(first, 10, 64)
	return id, err == nil && name == model.PreviewDomain(d.SiteID, id)
}

func cleanPreviews(ctx context.Context, e *etcdc.Client, sites map[uint64]*siteHistory) error {
	start, end := "/d/", etcdc.GetPrefixRangeEnd("/d/")
	removed := 0
	for {
		rows, err := e.Get(ctx, start, etcdc.WithRange(end), etcdc.WithLimit(512))
		if err != nil {
			return err
		}
		for _, kv := range rows.Kvs {
			var d model.Domain
			if err := cbor.Unmarshal(kv.Value, &d); err != nil {
				return fmt.Errorf("reading %s: %w", kv.Key, err)
			}
			key := string(kv.Key)
			u, ok := previewUpload(key, d)
			if !ok {
				continue
			}
			parent := model.SiteKey(d.SiteID)
			if h := sites[d.SiteID]; h != nil && h.site != nil {
				if h.uploads[u] {
					continue
				}
				parent = model.UploadKey(d.SiteID, u)
			}
			ok, err = model.DeleteOrphanPreview(ctx, e, strings.TrimPrefix(key, "/d/"), kv.ModRevision, parent)
			if err != nil {
				return err
			}
			if ok {
				removed++
			}
		}
		if !rows.More {
			break
		}
		start = string(rows.Kvs[len(rows.Kvs)-1].Key) + "\x00"
	}
	log.Printf("Removed %d orphaned preview domains and their certificate entries", removed)
	return nil
}
