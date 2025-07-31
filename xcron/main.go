package main

import (
	"context"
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

const KEPT_LAUNCHES = 20

func main() {
	ctx := context.Background()

	etcd, err := etcdc.New(shared.EtcdConfig)
	if err != nil {
		log.Fatalf("Failed to dial etcd (%s)", err)
	}
	defer func() {
		_ = etcd.Close()
	}()

	// Track data structures for processing
	siteLaunches := make(map[uint64][]model.Launch)
	siteData := make(map[uint64]*model.Site)
	siteRevisions := make(map[uint64]int64)
	// Track deletions per site
	type siteDeletions struct {
		launchIDs []uint64
		uploadIDs []uint64
	}
	deletionsPerSite := make(map[uint64]*siteDeletions)

	// First pass: Collect all site data and launch data
	res, err := etcd.Get(ctx, "/s/", etcdc.WithPrefix())
	if err != nil {
		log.Fatalf("Failed to get data from etcd: %v", err)
	}

	// Temporary map to collect launch data
	launchData := make(map[uint64]map[uint64]model.Launch) // siteID -> launchID -> Launch

	for _, kv := range res.Kvs {
		k := string(kv.Key)
		v := kv.Value
		parts := strings.Split(k, "/")
		if len(parts) < 3 {
			continue
		}
		siteId, err := strconv.ParseUint(parts[2], 10, 64)
		if err != nil {
			log.Printf("Failed to parse site ID from %s: %v", k, err)
			continue
		}

		switch len(parts) {
		case 3:
			// This is a site record /s/{siteID}
			var s model.Site
			if err := cbor.Unmarshal(v, &s); err != nil {
				log.Printf("Failed to unmarshal site %d: %v", siteId, err)
				continue
			}
			log.Printf("Site %d has %d uploads, %d launches", siteId, len(s.Uploads), len(s.Launches))
			siteData[siteId] = &s
			siteRevisions[siteId] = kv.ModRevision
		case 5:
			// This is either an upload or launch record /s/{siteID}/{u|l}/{id}
			switch parts[3] {
			case "u":
				log.Printf("Found upload %s for site %d", k, siteId)
			case "l":
				// Parse launch ID
				launch_id, err := strconv.ParseUint(parts[4], 10, 64)
				if err != nil {
					log.Printf("Failed to parse launch ID from %s: %v", k, err)
					continue
				}

				// Unmarshal launch data
				var l model.Launch
				if err := cbor.Unmarshal(v, &l); err != nil {
					log.Printf("Failed to unmarshal launch %d for site %d: %v", launch_id, siteId, err)
					continue
				}

				// Store launch data
				if launchData[siteId] == nil {
					launchData[siteId] = make(map[uint64]model.Launch)
				}
				launchData[siteId][launch_id] = l
				log.Printf("Found launch %d for site %d", launch_id, siteId)
			default:
				log.Printf("Weird key %s", k)
			}
		}
	}

	// Populate siteLaunches from collected launch data
	for siteID, launches := range launchData {
		launchList := make([]model.Launch, 0, len(launches))
		for _, launch := range launches {
			launchList = append(launchList, launch)
		}
		siteLaunches[siteID] = launchList
	}

	// Second pass: Process each site's launches
	for siteID, launches := range siteLaunches {
		log.Printf("Processing site %d with %d launches", siteID, len(launches))

		// Sort launches by ID (assuming newer launches have higher IDs)
		sort.Slice(launches, func(i, j int) bool {
			return launches[i].ID > launches[j].ID // Descending order
		})

		// Keep only the last KEPT_LAUNCHES launches
		if len(launches) > KEPT_LAUNCHES {
			log.Printf("Site %d has %d launches, will delete %d oldest ones", siteID, len(launches), len(launches)-KEPT_LAUNCHES)

			// Track uploads used by kept launches
			uploadsInUse := make(map[uint64]bool)
			for i := 0; i < KEPT_LAUNCHES && i < len(launches); i++ {
				if launches[i].UploadID != 0 {
					uploadsInUse[launches[i].UploadID] = true
				}
			}

			// Initialize deletions for this site
			deletions := &siteDeletions{
				launchIDs: []uint64{},
				uploadIDs: []uint64{},
			}

			// Collect launches and uploads to delete
			for i := KEPT_LAUNCHES; i < len(launches); i++ {
				deletions.launchIDs = append(deletions.launchIDs, launches[i].ID)

				// Only delete upload if it's not used by kept launches
				if launches[i].UploadID != 0 && !uploadsInUse[launches[i].UploadID] {
					deletions.uploadIDs = append(deletions.uploadIDs, launches[i].UploadID)
				}
			}

			deletionsPerSite[siteID] = deletions
		}
	}

	// Third pass: Execute atomic deletions per site
	totalLaunchesDeleted := 0
	totalUploadsDeleted := 0

	for siteID, deletions := range deletionsPerSite {
		site := siteData[siteID]
		if site == nil {
			log.Printf("Warning: Site %d data not found, skipping", siteID)
			continue
		}

		// Create a copy of the site data
		updatedSite := *site

		// Remove deleted launches from site
		for _, launchID := range deletions.launchIDs {
			delete(updatedSite.Launches, launchID)
		}

		// Remove deleted uploads from site
		for _, uploadID := range deletions.uploadIDs {
			delete(updatedSite.Uploads, uploadID)
		}

		// Marshal updated site
		siteBytes, err := encoding.Mode.Marshal(&updatedSite)
		if err != nil {
			log.Printf("Failed to marshal site %d: %v", siteID, err)
			continue
		}

		// Build transaction operations
		ops := []etcdc.Op{
			etcdc.OpPut("/s/"+strconv.FormatUint(siteID, 10), string(siteBytes)),
		}

		// Add delete operations for launches
		for _, launchID := range deletions.launchIDs {
			ops = append(ops, etcdc.OpDelete("/s/"+strconv.FormatUint(siteID, 10)+"/l/"+strconv.FormatUint(launchID, 10)))
		}

		// Add delete operations for uploads
		for _, uploadID := range deletions.uploadIDs {
			ops = append(ops, etcdc.OpDelete("/s/"+strconv.FormatUint(siteID, 10)+"/u/"+strconv.FormatUint(uploadID, 10)))
		}

		// Execute transaction with revision check
		log.Printf("Executing transaction for site %d: deleting %d launches and %d uploads",
			siteID, len(deletions.launchIDs), len(deletions.uploadIDs))

		siteKey := "/s/" + strconv.FormatUint(siteID, 10)
		siteRevision := siteRevisions[siteID]

		txn := etcd.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(siteKey), "=", siteRevision)).
			Then(ops...)
		resp, err := txn.Commit()
		if err != nil {
			log.Printf("Failed to execute transaction for site %d: %v", siteID, err)
			continue
		}

		if resp.Succeeded {
			totalLaunchesDeleted += len(deletions.launchIDs)
			totalUploadsDeleted += len(deletions.uploadIDs)
			log.Printf("Successfully cleaned site %d", siteID)
		} else {
			log.Printf("Transaction failed for site %d (revision mismatch - site was modified)", siteID)
		}
	}

	log.Printf("Total: deleted %d launches and %d uploads", totalLaunchesDeleted, totalUploadsDeleted)
}
