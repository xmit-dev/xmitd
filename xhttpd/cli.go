package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net/http"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/klauspost/compress/zstd"
	"github.com/xmit-co/xmit/protocol"
	"github.com/xmit-co/xmitd/encoding"
	"github.com/xmit-co/xmitd/etcd"
	"github.com/xmit-co/xmitd/model"
	"github.com/xmit-co/xmitd/shared"
	"github.com/zeebo/blake3"
	etcdc "go.etcd.io/etcd/client/v3"
	"golang.org/x/net/idna"
)

func hasFreeForAllSuffix(dom string) bool {
	for _, suffix := range shared.FreeForAllSuffixes {
		if strings.HasSuffix(dom, suffix) {
			return true
		}
	}
	return false
}

func (s server) getOrCreateSite(ctx context.Context, key, rawDom, teamStr string) (*model.Site, uint64, error) {
	dom, suggestedTeamID, err := sanitizeAndExtractSuffix(rawDom)
	if err != nil {
		return nil, 0, fmt.Errorf("could not sanitize domain %s: %v", rawDom, err)
	}
	// Prefer the Team field over @teamID syntax
	if teamStr != "" {
		teamID, err := strconv.ParseUint(teamStr, 10, 64)
		if err != nil {
			return nil, 0, fmt.Errorf("invalid team ID %s: %v", teamStr, err)
		}
		suggestedTeamID = teamID
	}

	keyLookup, err := model.LookupAPIKey(ctx, s.etcd, key)
	if err != nil {
		return nil, 0, fmt.Errorf("could not look up API key %s: %v", key, err)
	}
	if keyLookup == nil {
		return nil, 0, fmt.Errorf("unknown API key")
	}
	// If using a team API key, the suggested team must match the key's team
	if keyLookup.Type == model.OwnedByTeam && suggestedTeamID != 0 && suggestedTeamID != keyLookup.Owner {
		return nil, 0, fmt.Errorf("team API key belongs to team %d, cannot create sites for team %d", keyLookup.Owner, suggestedTeamID)
	}

	uid := keyLookup.Owner
	if keyLookup.Type == model.OwnedByTeam {
		uid = 0
	}

	requireTeamSelection := hasFreeForAllSuffix(dom)
	resolvedTeamID := suggestedTeamID

	for {
		domain, _, err := model.GetDomain(ctx, s.etcd, dom)
		if err != nil {
			return nil, uid, fmt.Errorf("could not look up domain %s: %v", dom, err)
		}
		if domain != nil {
			site, _, err := model.GetSite(ctx, s.etcd, domain.SiteID)
			if err != nil {
				return nil, uid, fmt.Errorf("could not look up site %d: %v", domain.SiteID, err)
			}
			if site == nil {
				return nil, uid, fmt.Errorf("could not find site %d", domain.SiteID)
			}
			if keyLookup.Type == model.OwnedByTeam && site.TeamID != keyLookup.Owner {
				return nil, uid, fmt.Errorf("API key belongs to team %d, not team %d", keyLookup.Owner, site.TeamID)
			} else if keyLookup.Type == model.OwnedByUser {
				team, _, err := model.GetTeam(ctx, s.etcd, site.TeamID)
				if err != nil {
					return nil, uid, fmt.Errorf("could not look up team %d: %v", site.TeamID, err)
				}
				if team == nil {
					return nil, uid, fmt.Errorf("could not find team %d", site.TeamID)
				}
				if _, ok := team.Users[keyLookup.Owner]; !ok {
					return nil, uid, fmt.Errorf("API key does not belong to a member of team %d", site.TeamID)
				}
			}
			return site, uid, nil
		}

		if requireTeamSelection && resolvedTeamID == 0 {
			// Try to auto-select if there's only one team available
			var availableTeams []uint64
			if keyLookup.Type == model.OwnedByTeam {
				// Team API key - only one team available
				availableTeams = []uint64{keyLookup.Owner}
			} else {
				// User API key - check all teams the user belongs to
				user, _, err := model.GetUser(ctx, s.etcd, keyLookup.Owner)
				if err != nil {
					return nil, uid, fmt.Errorf("could not look up user %d: %v", keyLookup.Owner, err)
				}
				if user != nil {
					for teamID := range user.Teams {
						availableTeams = append(availableTeams, teamID)
					}
				}
			}

			if len(availableTeams) == 1 {
				// Automatically use the only available team
				resolvedTeamID = availableTeams[0]
			} else if len(availableTeams) == 0 {
				return nil, uid, fmt.Errorf("this account does not belong to any teams")
			} else {
				return nil, uid, fmt.Errorf("domain %s requires a team ID suffix. Please specify your team using the format: %s@TEAM_ID (e.g., %s@42 for team 42)", dom, dom, dom)
			}
		}

		if resolvedTeamID == 0 {
			resolvedTeamID, err = s.findTeamID(ctx, dom)
			if err != nil {
				return nil, uid, err
			}
		}

		if keyLookup.Type == model.OwnedByTeam && resolvedTeamID != keyLookup.Owner {
			return nil, uid, fmt.Errorf("API key belongs to team %d, not team %d", keyLookup.Owner, resolvedTeamID)
		}

		team, teamRev, err := model.GetTeam(ctx, s.etcd, resolvedTeamID)
		if err != nil {
			return nil, uid, fmt.Errorf("could not look up team %d: %v", resolvedTeamID, err)
		}
		if team == nil {
			return nil, uid, fmt.Errorf("could not find team %d", resolvedTeamID)
		}
		if keyLookup.Type == model.OwnedByUser {
			if _, ok := team.Users[keyLookup.Owner]; !ok {
				return nil, uid, fmt.Errorf("API key does not belong to a member of team %d", resolvedTeamID)
			}
		}

		siteID, err := etcd.IncAndGet(ctx, s.etcd, "/C/s")
		if err != nil {
			return nil, uid, fmt.Errorf("could not allocate site: %v", err)
		}
		domain = &model.Domain{
			Name:   dom,
			SiteID: siteID,
		}
		domainBytes, err := encoding.Mode.Marshal(domain)
		if err != nil {
			return nil, uid, fmt.Errorf("could not marshal domain: %v", err)
		}
		site := &model.Site{
			ID:       siteID,
			TeamID:   resolvedTeamID,
			Name:     dom,
			Settings: team.DefaultSettings,
			Domains: map[string]struct{}{
				dom: {},
			},
		}
		siteBytes, err := encoding.Mode.Marshal(site)
		if err != nil {
			return nil, uid, fmt.Errorf("could not marshal site: %v", err)
		}
		if team.Sites == nil {
			team.Sites = make(map[uint64]struct{})
		}
		team.Sites[siteID] = struct{}{}
		teamBytes, err := encoding.Mode.Marshal(team)
		if err != nil {
			return nil, uid, fmt.Errorf("could not marshal team: %v", err)
		}
		domainKey := "/d/" + dom
		teamKey := fmt.Sprintf("/t/%d", resolvedTeamID)
		resp, err := s.etcd.Txn(ctx).
			If(
				etcdc.Compare(etcdc.ModRevision(teamKey), "=", teamRev),
				etcdc.Compare(etcdc.ModRevision(domainKey), "=", 0)).
			Then(
				etcdc.OpPut(domainKey, string(domainBytes)),
				etcdc.OpPut(fmt.Sprintf("/s/%d", siteID), string(siteBytes)),
				etcdc.OpPut(teamKey, string(teamBytes)),
			).Commit()
		if err != nil {
			return nil, uid, fmt.Errorf("could not create site: %v", err)
		}
		if resp.Succeeded {
			return site, uid, nil
		}
	}
}

func respondCBORCompressed(w http.ResponseWriter, contentType string, compressor io.WriteCloser, v interface{}) error {
	w.Header().Add("Content-Type", contentType)
	w.Header().Add("Cache-Control", "no-cache")
	defer compressor.Close()
	return encoding.Mode.NewEncoder(compressor).Encode(v)
}

func respondCBOR(w http.ResponseWriter, r *http.Request, v interface{}) error {
	accept := r.Header.Get("Accept")
	// Use gzip only when client explicitly accepts application/cbor+gzip
	if strings.Contains(accept, "application/cbor+gzip") {
		return respondCBORCompressed(w, "application/cbor+gzip", gzip.NewWriter(w), v)
	}
	// Default to zstd for all other cases
	compressor, err := zstd.NewWriter(w)
	if err != nil {
		return err
	}
	return respondCBORCompressed(w, "application/cbor+zstd", compressor, v)
}

func sendCLIError(w http.ResponseWriter, r *http.Request, err error) {
	var msg string
	if err == nil {
		msg = "unknown error"
	} else {
		msg = err.Error()
	}
	if err = respondCBOR(w, r, protocol.Response{
		Errors: []string{fmt.Sprintf("Error encountered: %s", msg)},
	}); err != nil {
		log.Printf("Failed to respond: %v", err)
	}
}

type zstdReadCloser struct {
	*zstd.Decoder
}

func (z *zstdReadCloser) Close() error {
	z.Decoder.Close()
	return nil
}

func getDecompressor(r *http.Request, body io.Reader) (io.ReadCloser, error) {
	contentType := r.Header.Get("Content-Type")

	// Use buffered reader to allow peeking at magic bytes
	br := bufio.NewReader(body)

	// Check headers first for explicit encoding
	if strings.Contains(contentType, "gzip") {
		return gzip.NewReader(br)
	}

	// Peek at first 4 bytes to detect compression format
	magic, err := br.Peek(4)
	if err != nil && err != io.EOF {
		return nil, fmt.Errorf("failed to peek at data: %w", err)
	}

	// Check for gzip magic bytes (1f 8b)
	if len(magic) >= 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		return gzip.NewReader(br)
	}

	// Check for zstd magic bytes (28 b5 2f fd)
	if len(magic) >= 4 && magic[0] == 0x28 && magic[1] == 0xb5 && magic[2] == 0x2f && magic[3] == 0xfd {
		decoder, err := zstd.NewReader(br)
		if err != nil {
			return nil, fmt.Errorf("zstd decompression failed: %w", err)
		}
		return &zstdReadCloser{decoder}, nil
	}

	// For backward compatibility, if Content-Type suggests zstd but magic bytes don't match,
	// try zstd anyway (in case of older format or variation)
	if strings.Contains(contentType, "zstd") {
		decoder, err := zstd.NewReader(br)
		if err != nil {
			return nil, fmt.Errorf("zstd decompression failed: %w", err)
		}
		return &zstdReadCloser{decoder}, nil
	}

	// No compression detected, return as-is
	return io.NopCloser(br), nil
}

func (s server) serveClientAPI(w http.ResponseWriter, r *http.Request) {
	s.cliSemaphore <- struct{}{}
	defer func() {
		<-s.cliSemaphore
	}()

	capped := http.MaxBytesReader(w, r.Body, 1<<28) // 256MB compressed ought to be enough for anyone
	decompressed, err := getDecompressor(r, capped)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	defer decompressed.Close()
	decoder := cbor.NewDecoder(decompressed)

	ctx := r.Context()

	switch r.URL.Path {
	case "/api/cli/0/suggest", "/api/0/suggest":
		var req protocol.BundleSuggestRequest
		if err := decoder.Decode(&req); err != nil {
			sendCLIError(w, r, err)
			return
		}
		site, _, err := s.getOrCreateSite(ctx, req.Key, req.Domain, req.Team)
		if err != nil {
			sendCLIError(w, r, err)
			return
		}
		p := fmt.Sprintf("%d/b/%s", site.ID, base64.RawURLEncoding.EncodeToString(req.ID[:]))
		if !s.store.Has(ctx, p) {
			if err = respondCBOR(w, r, protocol.BundleSuggestResponse{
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
			sendCLIError(w, r, err)
			return
		}
		if err = respondCBOR(w, r, protocol.BundleSuggestResponse{
			Response: protocol.Response{
				Success: true,
			},
			Present: true,
			Missing: missing,
		}); err != nil {
			log.Printf("Failed to respond: %v", err)
		}
	case "/api/cli/0/bundle", "/api/0/bundle":
		var req protocol.BundleUploadRequest
		if err := decoder.Decode(&req); err != nil {
			sendCLIError(w, r, err)
			return
		}
		site, _, err := s.getOrCreateSite(ctx, req.Key, req.Domain, req.Team)
		if err != nil {
			sendCLIError(w, r, err)
			return
		}
		b := req.Bundle
		bh := protocol.Hash(blake3.Sum256(b))
		p := fmt.Sprintf("%d/b/%s", site.ID, base64.RawURLEncoding.EncodeToString(bh[:]))

		// Upload bundle and find missing parts in parallel
		var wg sync.WaitGroup
		var uploadErr, missingErr error
		var missing []protocol.Hash

		wg.Add(2)

		go func() {
			defer wg.Done()
			if err := s.store.Put(ctx, p, b); err != nil {
				uploadErr = err
			}
		}()

		go func() {
			defer wg.Done()
			var err error
			missing, err = s.findMissingFromBundle(ctx, b, site.ID)
			if err != nil {
				missingErr = err
			}
		}()

		wg.Wait()

		if uploadErr != nil {
			sendCLIError(w, r, uploadErr)
			return
		}
		if missingErr != nil {
			sendCLIError(w, r, missingErr)
			return
		}

		if err = respondCBOR(w, r, protocol.BundleUploadResponse{
			Response: protocol.Response{
				Success: true,
			},
			ID:      bh,
			Missing: missing,
		}); err != nil {
			log.Printf("Failed to respond: %v", err)
		}
	case "/api/cli/0/missing", "/api/0/missing":
		// Stream parts directly from CBOR decoder
		site, uploadErr := s.streamMissingParts(ctx, decoder)
		if uploadErr != nil {
			sendCLIError(w, r, uploadErr)
			return
		}
		_ = site // site used for processing

		if err = respondCBOR(w, r, protocol.MissingUploadResponse{
			Response: protocol.Response{
				Success: true,
			},
		}); err != nil {
			log.Printf("Failed to respond: %v", err)
		}
	case "/api/cli/0/finalize", "/api/0/finalize":
		var req protocol.FinalizeUploadRequest
		if err := decoder.Decode(&req); err != nil {
			sendCLIError(w, r, err)
			return
		}
		site, uid, err := s.getOrCreateSite(ctx, req.Key, req.Domain, req.Team)
		if err != nil {
			sendCLIError(w, r, err)
			return
		}
		msg, err := s.finalize(ctx, uid, site, req.ID, req.Domain)
		if err != nil {
			sendCLIError(w, r, err)
			return
		}
		if err = respondCBOR(w, r, protocol.FinalizeUploadResponse{
			Response: protocol.Response{
				Messages: []string{msg},
				Success:  true,
			},
		}); err != nil {
			log.Printf("Failed to respond: %v", err)
		}
	case "/api/cli/0/dl/bundle", "/api/0/dl/bundle":
		var req protocol.BundleDownloadRequest
		if err := decoder.Decode(&req); err != nil {
			sendCLIError(w, r, fmt.Errorf("decoding request: %v", err))
			return
		}
		site, _, err := s.getOrCreateSite(ctx, req.Key, req.Domain, req.Team)
		if err != nil {
			sendCLIError(w, r, fmt.Errorf("getting site: %v", err))
			return
		}
		var upload *model.Upload
		if req.ID == "" {
			upload, err = model.GetLastUpload(ctx, s.etcd, site.ID)
			if err != nil {
				sendCLIError(w, r, fmt.Errorf("getting last upload: %v", err))
				return
			}
		} else {
			uploadID, err := strconv.ParseUint(req.ID, 10, 64)
			if err != nil {
				sendCLIError(w, r, fmt.Errorf("invalid upload ID: %v", err))
				return
			}
			upload, err = model.GetUpload(ctx, s.etcd, site.ID, uploadID)
			if err != nil {
				sendCLIError(w, r, fmt.Errorf("getting upload: %v", err))
				return
			}
		}
		if upload == nil {
			sendCLIError(w, r, fmt.Errorf("upload not found (ID: %v)", req.ID))
			return
		}
		bh := upload.Bundle
		bundlePath := fmt.Sprintf("%d/b/%s", site.ID, base64.RawURLEncoding.EncodeToString(bh[:]))
		bundle, err := s.store.Get(ctx, bundlePath, true)
		if err != nil {
			sendCLIError(w, r, fmt.Errorf("fetching bundle: %v", err))
			return
		}
		if err = respondCBOR(w, r, &protocol.BundleDownloadResponse{
			Response: protocol.Response{
				Success: true,
			},
			Bundle: bundle,
		}); err != nil {
			log.Printf("Failed to respond: %v", err)
		}
	case "/api/cli/0/dl/parts", "/api/0/dl/parts":
		var req protocol.PartsDownloadRequest
		if err := decoder.Decode(&req); err != nil {
			sendCLIError(w, r, err)
			return
		}
		site, _, err := s.getOrCreateSite(ctx, req.Key, req.Domain, req.Team)
		if err != nil {
			sendCLIError(w, r, err)
			return
		}
		resp := &protocol.PartsDownloadResponse{
			Response: protocol.Response{
				Success: true,
			},
		}
		hashes := make(map[string]struct{})
		for _, h := range req.Hashes {
			hashes[base64.RawURLEncoding.EncodeToString(h[:])] = struct{}{}
		}
		size := 0
		for h := range hashes {
			partPath := fmt.Sprintf("%d/p/%s", site.ID, h)
			part, err := s.store.Get(ctx, partPath, true)
			if err != nil {
				sendCLIError(w, r, err)
				return
			}
			resp.Parts = append(resp.Parts, part)
			size += len(part)
			if size > 1<<28 {
				break
			}
		}
		if err = respondCBOR(w, r, resp); err != nil {
			log.Printf("Failed to respond: %v", err)
		}
	case "/api/cli/0/teams", "/api/0/teams":
		var req protocol.ListTeamsRequest
		if err := decoder.Decode(&req); err != nil {
			sendCLIError(w, r, err)
			return
		}
		keyLookup, err := model.LookupAPIKey(ctx, s.etcd, req.Key)
		if err != nil {
			sendCLIError(w, r, fmt.Errorf("could not look up API key: %v", err))
			return
		}
		if keyLookup == nil {
			sendCLIError(w, r, fmt.Errorf("unknown API key"))
			return
		}

		var teams []protocol.Team
		if keyLookup.Type == model.OwnedByTeam {
			// Team API key - return only the team that owns the key
			team, _, err := model.GetTeam(ctx, s.etcd, keyLookup.Owner)
			if err != nil {
				sendCLIError(w, r, fmt.Errorf("could not look up team %d: %v", keyLookup.Owner, err))
				return
			}
			if team != nil {
				teams = append(teams, protocol.Team{
					ID:   fmt.Sprintf("%d", team.ID),
					Name: team.Name,
				})
			}
		} else {
			// User API key - return all teams the user belongs to
			user, _, err := model.GetUser(ctx, s.etcd, keyLookup.Owner)
			if err != nil {
				sendCLIError(w, r, fmt.Errorf("could not look up user %d: %v", keyLookup.Owner, err))
				return
			}
			if user != nil {
				// Collect team IDs and sort them from highest to lowest
				var teamIDs []uint64
				for teamID := range user.Teams {
					teamIDs = append(teamIDs, teamID)
				}
				sort.Slice(teamIDs, func(i, j int) bool {
					return teamIDs[i] > teamIDs[j]
				})

				for _, teamID := range teamIDs {
					team, _, err := model.GetTeam(ctx, s.etcd, teamID)
					if err != nil {
						sendCLIError(w, r, fmt.Errorf("could not look up team %d: %v", teamID, err))
						return
					}
					if team != nil {
						teams = append(teams, protocol.Team{
							ID:   fmt.Sprintf("%d", team.ID),
							Name: team.Name,
						})
					}
				}
			}
		}

		if err = respondCBOR(w, r, protocol.ListTeamsResponse{
			Response: protocol.Response{
				Success: true,
			},
			Teams:         teams,
			ManagementURL: "https://" + shared.OurDomain + "/admin",
		}); err != nil {
			log.Printf("Failed to respond: %v", err)
		}
	case "/api/cli/0/request-key", "/api/0/request-key":
		var req protocol.RequestKeyRequest
		if err := decoder.Decode(&req); err != nil {
			sendCLIError(w, r, err)
			return
		}

		// Generate a unique request ID
		var rnd [16]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			sendCLIError(w, r, fmt.Errorf("failed to generate request ID: %v", err))
			return
		}
		requestID := base64.RawURLEncoding.EncodeToString(rnd[:])

		// Generate secret for the requester
		var secretBytes [32]byte
		if _, err := rand.Read(secretBytes[:]); err != nil {
			sendCLIError(w, r, fmt.Errorf("failed to generate secret: %v", err))
			return
		}
		secret := base64.RawURLEncoding.EncodeToString(secretBytes[:])
		secretHash := protocol.Hash(blake3.Sum256([]byte(secret)))

		// Create key request
		keyRequest := &model.KeyRequest{
			ID:         requestID,
			CreatedAt:  time.Now(),
			Name:       req.Name,
			SecretHash: secretHash,
		}
		if err := model.CreateKeyRequest(ctx, s.etcd, keyRequest); err != nil {
			sendCLIError(w, r, fmt.Errorf("failed to create key request: %v", err))
			return
		}

		browserURL := fmt.Sprintf("https://%s/provide-key/%s", shared.OurDomain, requestID)
		pollURL := fmt.Sprintf("/api/await-key/%s", requestID)

		if err = respondCBOR(w, r, protocol.RequestKeyResponse{
			Response: protocol.Response{
				Success: true,
			},
			BrowserURL: browserURL,
			PollURL:    pollURL,
			Secret:     secret,
			RequestID:  requestID,
		}); err != nil {
			log.Printf("Failed to respond: %v", err)
		}
	default:
		http.NotFound(w, r)
	}
}

func (s server) serveAwaitKey(w http.ResponseWriter, r *http.Request, requestID string) {
	ctx := r.Context()

	// Get secret from query parameter
	secret := r.URL.Query().Get("secret")
	if secret == "" {
		http.Error(w, "Secret required", http.StatusUnauthorized)
		return
	}

	// Check if request exists
	keyRequest, modRevision, err := model.GetKeyRequest(ctx, s.etcd, requestID)
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed to get key request: %v", err), http.StatusInternalServerError)
		return
	}
	if keyRequest == nil {
		http.Error(w, "Key request not found", http.StatusNotFound)
		return
	}

	// Verify secret
	providedSecretHash := protocol.Hash(blake3.Sum256([]byte(secret)))
	if providedSecretHash != keyRequest.SecretHash {
		http.Error(w, "Invalid secret", http.StatusUnauthorized)
		return
	}

	// If the key is already set, return it immediately
	if keyRequest.Key != "" {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write([]byte(keyRequest.Key)); err != nil {
			log.Printf("Failed to write key: %v", err)
		}
		return
	}

	// Watch for changes to the key request
	watchKey := model.KeyRequestKey(requestID)
	watcher := s.etcd.Watch(ctx, watchKey, etcdc.WithRev(modRevision))

	for {
		select {
		case <-ctx.Done():
			http.Error(w, "Request timeout", http.StatusRequestTimeout)
			return
		case watchResp, ok := <-watcher:
			if !ok {
				http.Error(w, "Watch channel closed", http.StatusInternalServerError)
				return
			}
			if watchResp.Err() != nil {
				http.Error(w, fmt.Sprintf("Watch error: %v", watchResp.Err()), http.StatusInternalServerError)
				return
			}
			for _, event := range watchResp.Events {
				if event.Type == etcdc.EventTypePut {
					var kr model.KeyRequest
					if err := cbor.Unmarshal(event.Kv.Value, &kr); err != nil {
						http.Error(w, fmt.Sprintf("Failed to unmarshal key request: %v", err), http.StatusInternalServerError)
						return
					}
					if kr.Key != "" {
						w.Header().Set("Content-Type", "text/plain")
						w.WriteHeader(http.StatusOK)
						if _, err := w.Write([]byte(kr.Key)); err != nil {
							log.Printf("Failed to write key: %v", err)
						}
						return
					}
				}
			}
		}
	}
}

func (s server) findMissingFromPath(ctx context.Context, path string, siteID uint64) ([]protocol.Hash, error) {
	b, err := s.store.Get(ctx, path, true)
	if err != nil {
		return nil, err
	}
	return s.findMissingFromBundle(ctx, b, siteID)
}

func (s server) findMissingFromBundle(ctx context.Context, bundle []byte, siteID uint64) ([]protocol.Hash, error) {
	// Unmarshal bundle and fetch known parts in parallel
	var n protocol.Node
	var partKeys []string
	var unmarshalErr, keysErr error
	var wg sync.WaitGroup

	wg.Add(2)

	go func() {
		defer wg.Done()
		unmarshalErr = cbor.Unmarshal(bundle, &n)
	}()

	partPrefix := fmt.Sprintf("%d/p/", siteID)
	go func() {
		defer wg.Done()
		partKeys, keysErr = s.store.KeysOfPrefix(ctx, partPrefix)
	}()

	wg.Wait()

	if unmarshalErr != nil {
		return nil, unmarshalErr
	}
	if keysErr != nil {
		return nil, keysErr
	}

	known := make(map[protocol.Hash]struct{}, len(partKeys))
	for _, k := range partKeys {
		h64 := strings.TrimPrefix(k, partPrefix)
		h, err := base64.RawURLEncoding.DecodeString(h64)
		if err != nil {
			return nil, fmt.Errorf("could not decode hash %s: %v", h64, err)
		}
		known[protocol.Hash(h)] = struct{}{}
	}
	var missing []protocol.Hash
	missingTraversal(&n, &missing, known)
	return missing, nil
}

func missingTraversal(p *protocol.Node, missing *[]protocol.Hash, known map[protocol.Hash]struct{}) {
	if p.Hash != nil {
		if _, ok := known[*p.Hash]; !ok {
			*missing = append(*missing, *p.Hash)
		}
	}
	if p.Children != nil {
		for _, c := range p.Children {
			missingTraversal(c, missing, known)
		}
	}
}

func (s server) streamMissingParts(ctx context.Context, decoder *cbor.Decoder) (*model.Site, error) {
	var req protocol.MissingUploadRequest
	if err := decoder.Decode(&req); err != nil {
		return nil, fmt.Errorf("decode request: %w", err)
	}

	site, _, err := s.getOrCreateSite(ctx, req.Key, req.Domain, req.Team)
	if err != nil {
		return nil, err
	}

	// Process parts in parallel
	parts := make(chan []byte, shared.Workers*2)
	var wg sync.WaitGroup
	var uploadErr error
	var errOnce sync.Once

	// Start workers
	for range shared.Workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for b := range parts {
				if err := s.processPart(ctx, site.ID, b); err != nil {
					errOnce.Do(func() { uploadErr = err })
					return
				}
			}
		}()
	}

	// Feed parts to workers
	for _, b := range req.Parts {
		if uploadErr != nil {
			break
		}
		parts <- b
	}
	close(parts)
	wg.Wait()

	if uploadErr != nil {
		return nil, uploadErr
	}
	return site, nil
}

func (s server) processPart(ctx context.Context, siteID uint64, b []byte) error {
	h := blake3.Sum256(b)
	h64 := base64.RawURLEncoding.EncodeToString(h[:])

	// Stream to gzip and brotli compressors in parallel while uploading raw
	// Each compressor uploads immediately after finishing
	var wg sync.WaitGroup
	var uploadErr error
	var errOnce sync.Once

	// Set up pipes for streaming compression
	gzipPR, gzipPW := io.Pipe()
	brotliPR, brotliPW := io.Pipe()

	wg.Add(4)

	// Gzip compressor + upload goroutine
	go func() {
		defer wg.Done()
		var gzipBuf bytes.Buffer
		gzipW := gzip.NewWriter(&gzipBuf)
		if _, err := io.Copy(gzipW, gzipPR); err != nil {
			errOnce.Do(func() { uploadErr = fmt.Errorf("gzip compress: %w", err) })
			return
		}
		gzipW.Close()

		// Upload immediately after compression
		gzipResult := &shared.PersistedCompression{}
		if gzipBuf.Len() < len(b) {
			gzipResult.Data = gzipBuf.Bytes()
		} else {
			gzipResult.Skipped = true
		}
		gzipBytes, err := encoding.Mode.Marshal(gzipResult)
		if err != nil {
			errOnce.Do(func() { uploadErr = fmt.Errorf("gzip marshal: %w", err) })
			return
		}
		gzipp := fmt.Sprintf("%d/z/%s", siteID, h64)
		if err := s.store.Put(ctx, gzipp, gzipBytes); err != nil {
			errOnce.Do(func() { uploadErr = fmt.Errorf("gzip upload: %w", err) })
		}
	}()

	// Brotli compressor + upload goroutine
	go func() {
		defer wg.Done()
		var brotliBuf bytes.Buffer
		cmd := exec.Command("brotli", "-q", "6", "--stdout")
		cmd.Stdin = brotliPR
		cmd.Stdout = &brotliBuf
		if err := cmd.Run(); err != nil {
			errOnce.Do(func() { uploadErr = fmt.Errorf("brotli compress: %w", err) })
			return
		}

		// Upload immediately after compression
		brotliResult := &shared.PersistedCompression{}
		if brotliBuf.Len() < len(b) {
			brotliResult.Data = brotliBuf.Bytes()
		} else {
			brotliResult.Skipped = true
		}
		brotliBytes, err := encoding.Mode.Marshal(brotliResult)
		if err != nil {
			errOnce.Do(func() { uploadErr = fmt.Errorf("brotli marshal: %w", err) })
			return
		}
		brotlip := fmt.Sprintf("%d/B/%s", siteID, h64)
		if err := s.store.Put(ctx, brotlip, brotliBytes); err != nil {
			errOnce.Do(func() { uploadErr = fmt.Errorf("brotli upload: %w", err) })
		}
	}()

	// Stream input to both compressors
	go func() {
		defer wg.Done()
		defer gzipPW.Close()
		defer brotliPW.Close()
		mw := io.MultiWriter(gzipPW, brotliPW)
		if _, err := io.Copy(mw, bytes.NewReader(b)); err != nil {
			errOnce.Do(func() { uploadErr = fmt.Errorf("stream to compressors: %w", err) })
		}
	}()

	// Upload raw in parallel
	go func() {
		defer wg.Done()
		p := fmt.Sprintf("%d/p/%s", siteID, h64)
		if err := s.store.Put(ctx, p, b); err != nil {
			errOnce.Do(func() { uploadErr = fmt.Errorf("raw upload: %w", err) })
		}
	}()

	wg.Wait()
	return uploadErr
}

func sanitizeAndExtractSuffix(in string) (sanitized string, teamID uint64, err error) {
	parts := strings.Split(in, "@")
	domain := parts[0]
	sanitized, err = idna.Lookup.ToASCII(domain)
	if err != nil {
		err = fmt.Errorf("invalid domain %s: %v", domain, err)
		return
	}
	if len(parts) > 1 {
		teamID, err = strconv.ParseUint(parts[1], 10, 64)
		if err != nil {
			err = fmt.Errorf("invalid team ID %s: %v", parts[1], err)
			return
		}
	}
	return
}

func (s server) ensureCert(ctx context.Context, domain string) error {
	certKvs, err := s.etcd.Get(ctx, fmt.Sprintf("/c/%s", domain), etcdc.WithSerializable())
	if err != nil {
		return fmt.Errorf("could not get certs: %v", err)
	}
	if len(certKvs.Kvs) == 0 || len(certKvs.Kvs[0].Value) == 0 {
		var domains []string
		if strings.HasPrefix(domain, "www.") {
			domains = []string{domain}
		} else {
			domains = []string{domain, "www." + domain}
		}
		res, err := s.lego.Certificate.Obtain(certificate.ObtainRequest{
			Domains: domains,
			Bundle:  true,
		})
		if err != nil {
			return fmt.Errorf("could not obtain cert: %v", err)
		}
		pair := shared.CertPair{
			Cert: res.Certificate,
			Key:  res.PrivateKey,
		}
		b, err := encoding.Mode.Marshal(pair)
		if err != nil {
			return fmt.Errorf("could not marshal cert: %v", err)
		}
		_, err = s.etcd.Put(ctx, "/c/"+domain, string(b))
		if err != nil {
			return fmt.Errorf("could not save cert: %v", err)
		}
	}
	return nil
}

func (s server) createUpload(ctx context.Context, siteID uint64, u *model.Upload) error {
	b, err := encoding.Mode.Marshal(u)
	if err != nil {
		return fmt.Errorf("cbor marshal failed: %v", err)
	}
	domainName := fmt.Sprintf("%d.%d.%s", u.ID, siteID, shared.OurDomain)
	if _, err := model.AskForCert(ctx, s.etcd, domainName); err != nil {
		return fmt.Errorf("ask for cert failed: %v", err)
	}
	domain := model.Domain{
		Name:   domainName,
		SiteID: siteID,
		Bundle: &(u.Bundle),
	}
	db, err := encoding.Mode.Marshal(domain)
	if err != nil {
		return fmt.Errorf("cbor marshal failed: %v", err)
	}
	for {
		site, sm, err := model.GetSite(ctx, s.etcd, siteID)
		if err != nil {
			return fmt.Errorf("get site failed: %v", err)
		}
		if site == nil {
			return fmt.Errorf("site not found")
		}
		if site.Uploads == nil {
			site.Uploads = make(map[uint64]struct{})
		}
		site.Uploads[u.ID] = struct{}{}
		sb, err := encoding.Mode.Marshal(site)
		if err != nil {
			return fmt.Errorf("cbor marshal failed: %v", err)
		}
		siteKey := fmt.Sprintf("/s/%d", siteID)
		txn, err := s.etcd.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(siteKey), "=", sm)).
			Then(etcdc.OpPut(siteKey, string(sb)),
				etcdc.OpPut(fmt.Sprintf("/s/%d/u/%d", siteID, u.ID), string(b)),
				etcdc.OpPut(fmt.Sprintf("/d/%s", domain.Name), string(db))).
			Commit()
		if err != nil {
			return fmt.Errorf("etcd write failed: %v", err)
		}
		if txn.Succeeded {
			break
		}
	}
	return nil
}

// Create upload, maybe create launch
func (s server) finalize(ctx context.Context, uid uint64, site *model.Site, bundle protocol.Hash, domainInput string) (string, error) {
	now := time.Now()

	domain, _, err := sanitizeAndExtractSuffix(domainInput)
	if err != nil {
		return "", fmt.Errorf("could not sanitize domain %s: %v", domain, err)
	}

	if err := s.ensureCert(ctx, domain); err != nil {
		return "", err
	}

	// Verify bundle exists in storage before proceeding
	bundlePath := fmt.Sprintf("%d/b/%s", site.ID, base64.RawURLEncoding.EncodeToString(bundle[:]))
	if !s.store.Has(ctx, bundlePath) {
		return "", fmt.Errorf("bundle %s not found in storage at path %s", base64.RawURLEncoding.EncodeToString(bundle[:]), bundlePath)
	}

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
		if err = s.createUpload(ctx, site.ID, &model.Upload{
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

	uploadDomain := fmt.Sprintf("%d.%d.%s", uploadID, site.ID, shared.OurDomain)

	if site.Settings.PublishInstantly {
		lastLaunch, err := model.GetLastLaunch(ctx, s.etcd, site.ID)
		if err != nil {
			return "", fmt.Errorf("could not get last launch: %v", err)
		}
		if lastLaunch != nil && lastLaunch.UploadID == uploadID {
			return fmt.Sprintf("💤 Already latest launch (#%d), visible at https://%s & https://%s", lastLaunch.ID, domain, uploadDomain), nil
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
		go shared.SendDiscordNotification(shared.SiteDeployedNotification(domain, launchID, site.ID))
		return fmt.Sprintf("🚀 Launch #%d complete, visible at https://%s & https://%s", launchID, domain, uploadDomain), nil
	}

	if uploaded {
		return fmt.Sprintf("📤 Upload #%d complete, visible at https://%s",
			uploadID, uploadDomain), nil
	}

	return fmt.Sprintf("💤 Already latest upload (#%d), visible at https://%s",
		uploadID, uploadDomain), nil
}
