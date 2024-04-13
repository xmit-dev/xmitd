package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"github.com/fxamacker/cbor/v2"
	"github.com/klauspost/compress/zstd"
	"github.com/likexian/doh-go/dns"
	"github.com/xmit-co/xmit.co/encoding"
	"github.com/xmit-co/xmit.co/etcd"
	"github.com/xmit-co/xmit.co/model"
	"github.com/xmit-co/xmit.co/shared"
	"github.com/xmit-co/xmit/protocol"
	"github.com/zeebo/blake3"
	etcdc "go.etcd.io/etcd/client/v3"
	"golang.org/x/net/idna"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func (s server) findTeamID(ctx context.Context, domain string) (uint64, error) {
	parts := strings.Split(domain, ".")
	for i := 0; i < len(parts)-1; i++ {
		suffix := strings.Join(parts[i:], ".")
		cname, err := s.solver.Query(ctx, dns.Domain(suffix), dns.TypeCNAME)
		if err == nil {
			for _, rec := range cname.Answer {
				data := rec.Data
				if strings.HasSuffix(data, ".xmit.co.") {
					teamID, err := strconv.ParseUint(strings.TrimSuffix(data, ".xmit.co."), 10, 64)
					if err == nil {
						return teamID, nil
					}
				}
			}
		}
		txt, err := s.solver.Query(ctx, dns.Domain(suffix), dns.TypeTXT)
		if err == nil {
			for _, rec := range txt.Answer {
				data := strings.Trim(rec.Data, `"`)
				if strings.HasPrefix(data, "xmit=") {
					teamID, err := strconv.ParseUint(strings.TrimPrefix(data, "xmit="), 10, 64)
					if err != nil {
						return 0, fmt.Errorf("could not parse team ID %s in %s TXT: %v", data, suffix, err)
					}
					return teamID, nil
				}
			}
		}
	}
	return 0, fmt.Errorf("could not find a team for %s in DNS, please see https://xmit.co/docs", domain)
}

func (s server) identifyAndVerifyKey(ctx context.Context, teamID uint64, key string) (uint64, error) {
	keyLookup, err := model.LookupAPIKey(ctx, s.etcd, key)
	if err != nil {
		return 0, fmt.Errorf("could not look up API key %s: %v", key, err)
	}
	if keyLookup == nil {
		return 0, errors.New("unknown API key")
	}
	if keyLookup.Type == model.OwnedByTeam {
		if keyLookup.Owner != teamID {
			return 0, fmt.Errorf("API key %s is not owned by team %d", key, teamID)
		}
		return 0, nil
	} else {
		team, _, err := model.GetTeam(ctx, s.etcd, teamID)
		if err != nil {
			return 0, fmt.Errorf("could not look up team %d: %v", teamID, err)
		}
		if team == nil {
			return 0, fmt.Errorf("could not find a team %d", teamID)
		}
		if _, ok := team.Users[keyLookup.Owner]; !ok {
			return 0, fmt.Errorf("API key does not belong to team %d", teamID)
		}
		return keyLookup.Owner, nil
	}
}

func (s server) getOrCreateSite(ctx context.Context, teamID uint64, dom string) (*model.Site, error) {
	domain, _, err := model.GetDomain(ctx, s.etcd, dom)
	if err != nil {
		return nil, fmt.Errorf("could not look up domain %s: %v", dom, err)
	}
	if domain != nil {
		if domain.TeamID == teamID {
			site, _, err := model.GetSite(ctx, s.etcd, domain.SiteID)
			return site, err
		}
		return nil, fmt.Errorf("domain %s is already owned by another team", dom)
	}
	siteID, err := etcd.IncAndGet(ctx, s.etcd, "/C/s")
	if err != nil {
		return nil, fmt.Errorf("could not allocate site: %v", err)
	}
	domain = &model.Domain{
		Name:   dom,
		TeamID: teamID,
		SiteID: siteID,
	}
	domainBytes, err := encoding.Mode.Marshal(domain)
	if err != nil {
		return nil, fmt.Errorf("could not marshal domain: %v", err)
	}
	for {
		team, teamRev, err := model.GetTeam(ctx, s.etcd, teamID)
		if err != nil {
			return nil, fmt.Errorf("could not look up team %d: %v", teamID, err)
		}
		if team == nil {
			return nil, fmt.Errorf("could not find team %d", teamID)
		}
		site := &model.Site{
			ID:       siteID,
			TeamID:   teamID,
			Name:     dom,
			Settings: team.DefaultSettings,
			Domains: map[string]struct{}{
				dom: {},
			},
		}
		siteBytes, err := encoding.Mode.Marshal(site)
		if err != nil {
			return nil, fmt.Errorf("could not marshal site: %v", err)
		}
		if team.Sites == nil {
			team.Sites = make(map[uint64]struct{})
		}
		team.Sites[siteID] = struct{}{}
		teamBytes, err := encoding.Mode.Marshal(team)
		if err != nil {
			return nil, fmt.Errorf("could not marshal team: %v", err)
		}
		resp, err := s.etcd.Txn(ctx).
			If(
				etcdc.Compare(etcdc.ModRevision(fmt.Sprintf("/t/%d", teamID)), "=", teamRev),
				etcdc.Compare(etcdc.ModRevision("/d/"+dom), "=", 0)).
			Then(
				etcdc.OpPut("/d/"+dom, string(domainBytes)),
				etcdc.OpPut(fmt.Sprintf("/s/%d", siteID), string(siteBytes)),
				etcdc.OpPut(fmt.Sprintf("/t/%d", teamID), string(teamBytes)),
			).Commit()
		if err != nil {
			return nil, fmt.Errorf("could not create site: %v", err)
		}
		if resp.Succeeded {
			return site, nil
		}
	}
}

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

func sendCLIError(w http.ResponseWriter, err error) {
	var msg string
	if err == nil {
		msg = "unknown error"
	} else {
		msg = err.Error()
	}
	if err = respondCBORZ(w, protocol.Response{
		Errors: []string{msg},
	}); err != nil {
		log.Printf("Failed to respond: %v", err)
	}
}

func (s server) serveCLI(w http.ResponseWriter, r *http.Request) {
	ctx, span := cliTracer.Start(r.Context(), "cli")
	defer span.End()

	dec, err := zstd.NewReader(r.Body)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	defer dec.Close()
	switch r.URL.Path {
	case "/api/cli/0/suggest":
		span.SetName("suggest")
		var req protocol.BundleSuggestRequest
		err := cbor.NewDecoder(dec).Decode(&req)
		if err != nil {
			sendCLIError(w, err)
			return
		}
		dom, err := sanitize(req.Domain)
		if err != nil {
			sendCLIError(w, err)
			return
		}
		teamID, err := s.findTeamID(ctx, dom)
		if err != nil {
			sendCLIError(w, err)
			return
		}
		if _, err = s.identifyAndVerifyKey(ctx, teamID, req.Key); err != nil {
			sendCLIError(w, err)
			return
		}
		site, err := s.getOrCreateSite(ctx, teamID, dom)
		if err != nil {
			sendCLIError(w, err)
			return
		}
		p := fmt.Sprintf("%d/b/%s", site.ID, base64.RawURLEncoding.EncodeToString(req.ID[:]))
		if !s.store.Has(ctx, p) {
			if err = respondCBORZ(w, protocol.BundleSuggestResponse{
				Response: protocol.Response{
					Success: true,
				},
			}); err != nil {
				log.Printf("Failed to respond: %v", err)
			}
			return
		}
		missing, err := s.findMissingFromPath(ctx, p, site.ID)
		if err != nil {
			sendCLIError(w, err)
			return
		}
		if err = respondCBORZ(w, protocol.BundleSuggestResponse{
			Response: protocol.Response{
				Success: true,
			},
			Present: true,
			Missing: missing,
		}); err != nil {
			log.Printf("Failed to respond: %v", err)
		}
	case "/api/cli/0/bundle":
		span.SetName("bundle")
		var req protocol.BundleUploadRequest
		if err := cbor.NewDecoder(dec).Decode(&req); err != nil {
			sendCLIError(w, err)
			return
		}
		dom, err := sanitize(req.Domain)
		if err != nil {
			sendCLIError(w, err)
			return
		}
		teamID, err := s.findTeamID(ctx, dom)
		if err != nil {
			sendCLIError(w, err)
			return
		}
		if _, err = s.identifyAndVerifyKey(ctx, teamID, req.Key); err != nil {
			sendCLIError(w, err)
			return
		}
		site, err := s.getOrCreateSite(ctx, teamID, dom)
		if err != nil {
			sendCLIError(w, err)
			return
		}
		b := req.Bundle
		bh := protocol.Hash(blake3.Sum256(b))
		p := fmt.Sprintf("%d/b/%s", site.ID, base64.RawURLEncoding.EncodeToString(bh[:]))
		if err = s.store.Put(ctx, p, b); err != nil {
			sendCLIError(w, err)
			return
		}
		missing, err := s.findMissingFromBundle(ctx, b, site.ID)
		if err != nil {
			sendCLIError(w, err)
			return
		}
		if err = respondCBORZ(w, protocol.BundleUploadResponse{
			Response: protocol.Response{
				Success: true,
			},
			ID:      bh,
			Missing: missing,
		}); err != nil {
			log.Printf("Failed to respond: %v", err)
		}
	case "/api/cli/0/missing":
		span.SetName("missing")
		var req protocol.MissingUploadRequest
		if err := cbor.NewDecoder(dec).Decode(&req); err != nil {
			sendCLIError(w, err)
			return
		}
		dom, err := sanitize(req.Domain)
		if err != nil {
			sendCLIError(w, err)
			return
		}
		teamID, err := s.findTeamID(ctx, dom)
		if err != nil {
			sendCLIError(w, err)
			return
		}
		if _, err = s.identifyAndVerifyKey(ctx, teamID, req.Key); err != nil {
			sendCLIError(w, err)
			return
		}
		site, err := s.getOrCreateSite(ctx, teamID, dom)
		if err != nil {
			sendCLIError(w, err)
			return
		}
		for _, b := range req.Parts {
			h := blake3.Sum256(b)
			p := fmt.Sprintf("%d/p/%s", site.ID, base64.RawURLEncoding.EncodeToString(h[:]))
			if err = s.store.Put(ctx, p, b); err != nil {
				sendCLIError(w, err)
			}
		}
		if err = respondCBORZ(w, protocol.MissingUploadResponse{
			Response: protocol.Response{
				Success: true,
			},
		}); err != nil {
			log.Printf("Failed to respond: %v", err)
		}
	case "/api/cli/0/finalize":
		span.SetName("finalize")
		var req protocol.FinalizeUploadRequest
		if err := cbor.NewDecoder(dec).Decode(&req); err != nil {
			sendCLIError(w, err)
			return
		}
		dom, err := sanitize(req.Domain)
		if err != nil {
			sendCLIError(w, err)
			return
		}
		teamID, err := s.findTeamID(ctx, dom)
		if err != nil {
			sendCLIError(w, err)
			return
		}
		uid, err := s.identifyAndVerifyKey(ctx, teamID, req.Key)
		if err != nil {
			sendCLIError(w, err)
			return
		}
		site, err := s.getOrCreateSite(ctx, teamID, dom)
		if err != nil {
			sendCLIError(w, err)
			return
		}
		msg, err := s.finalize(ctx, uid, teamID, site, req.ID)
		if err != nil {
			sendCLIError(w, err)
			return
		}
		if err = respondCBORZ(w, protocol.FinalizeUploadResponse{
			Response: protocol.Response{
				Messages: []string{msg},
				Success:  true,
			},
		}); err != nil {
			log.Printf("Failed to respond: %v", err)
		}
	default:
		http.NotFound(w, r)
	}
}

func (s server) findMissingFromPath(ctx context.Context, path string, siteID uint64) ([]protocol.Hash, error) {
	b, err := s.store.Get(ctx, path)
	if err != nil {
		return nil, err
	}
	return s.findMissingFromBundle(ctx, b, siteID)
}

func (s server) findMissingFromBundle(ctx context.Context, bundle []byte, siteID uint64) ([]protocol.Hash, error) {
	var n protocol.Node
	err := cbor.Unmarshal(bundle, &n)
	if err != nil {
		return nil, err
	}
	var missing []protocol.Hash
	missingTraversal(ctx, s, &n, &missing, siteID)
	return missing, nil
}

func missingTraversal(ctx context.Context, s server, p *protocol.Node, res *[]protocol.Hash, siteID uint64) {
	if p.Hash != nil {
		if !s.store.Has(ctx, fmt.Sprintf("%d/p/%s", siteID, base64.RawURLEncoding.EncodeToString(p.Hash[:]))) {
			*res = append(*res, *p.Hash)
		}
	}
	if p.Children != nil {
		for _, c := range p.Children {
			missingTraversal(ctx, s, c, res, siteID)
		}
	}
}

func sanitize(domain string) (s string, e error) {
	s, e = idna.Lookup.ToASCII(domain)
	if e != nil {
		e = fmt.Errorf("invalid domain %s: %v", domain, e)
	}
	return
}

// Create upload, maybe create launch
func (s server) finalize(ctx context.Context, uid, teamID uint64, site *model.Site, bundle protocol.Hash) (string, error) {
	now := time.Now()

	var uploadID uint64
	uploaded := false
	lastUpload, err := model.GetLastUpload(ctx, s.etcd, site.ID)
	if err != nil {
		return "", fmt.Errorf("could not get last upload: %v", err)
	}
	if lastUpload != nil && bytes.Equal(lastUpload.Bundle[:], bundle[:]) {
		uploadID = lastUpload.ID
	} else {
		uploadID, err = etcd.IncAndGet(ctx, s.etcd, fmt.Sprintf("/C/s/%d/u", site.ID))
		if err != nil {
			return "", fmt.Errorf("could not allocate upload: %v", err)
		}
		if err = model.CreateUpload(ctx, s.etcd, teamID, site.ID, &model.Upload{
			ID:     uploadID,
			Bundle: bundle,
			At:     now,
			By:     uid,
			SiteID: site.ID,
		}); err != nil {
			return "", fmt.Errorf("could not create upload: %v", err)
		}
		uploaded = true
	}

	if site.Settings.PublishInstantly {
		lastLaunch, err := model.GetLastLaunch(ctx, s.etcd, site.ID)
		if err != nil {
			return "", fmt.Errorf("could not get last launch: %v", err)
		}
		if lastLaunch != nil && lastLaunch.UploadID == uploadID {
			return fmt.Sprintf("💤 Already latest launch (#%d)", lastLaunch.ID), nil
		}

		launchID, err := etcd.IncAndGet(ctx, s.etcd, fmt.Sprintf("/C/s/%d/l", site.ID))
		if err != nil {
			return "", fmt.Errorf("could not allocate launch: %v", err)
		}

		if err = model.CreateLaunch(ctx, s.etcd, site.ID, &model.Launch{
			ID:       launchID,
			UploadID: uploadID,
			At:       now,
			By:       uid,
			SiteID:   site.ID,
		}); err != nil {
			return "", fmt.Errorf("could not create launch: %v", err)
		}
		return fmt.Sprintf("🚀 Launch #%d complete!", launchID), nil
	}

	if uploaded {
		return fmt.Sprintf("📤 Upload #%d complete, visible at https://%d.%d.%s",
			uploadID, uploadID, site.ID, shared.OurDomain), nil
	}

	return fmt.Sprintf("💤 Already latest upload (#%d), visible at https://%d.%d.%s",
		uploadID, uploadID, site.ID, shared.OurDomain), nil
}
