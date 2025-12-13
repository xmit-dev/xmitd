package main

import (
	"context"
	"flag"
	"log"

	"github.com/fxamacker/cbor/v2"
	"github.com/xmit-co/xmitd/encoding"
	"github.com/xmit-co/xmitd/model"
	"github.com/xmit-co/xmitd/shared"
	etcdc "go.etcd.io/etcd/client/v3"
)

func main() {
	dryRun := flag.Bool("dry-run", true, "only report orphaned sites without removing them")
	flag.Parse()

	ctx := context.Background()

	etcd, err := etcdc.New(shared.EtcdConfig)
	if err != nil {
		log.Fatalf("Failed to dial etcd: %v", err)
	}
	defer func() {
		_ = etcd.Close()
	}()

	// Get all teams
	res, err := etcd.Get(ctx, "/t/", etcdc.WithPrefix(), etcdc.WithSerializable())
	if err != nil {
		log.Fatalf("Failed to get teams: %v", err)
	}

	totalOrphaned := 0
	totalRemoved := 0

	for _, kv := range res.Kvs {
		var team model.Team
		if err := cbor.Unmarshal(kv.Value, &team); err != nil {
			log.Printf("Failed to unmarshal team at %s: %v", kv.Key, err)
			continue
		}

		if len(team.Sites) == 0 {
			continue
		}

		// Find orphaned sites in this team
		var orphanedSites []uint64
		for siteID := range team.Sites {
			site, _, err := model.GetSite(ctx, etcd, siteID)
			if err != nil {
				log.Printf("Failed to check site %d in team %d: %v", siteID, team.ID, err)
				continue
			}
			if site == nil {
				orphanedSites = append(orphanedSites, siteID)
				log.Printf("Team %d (%s): site %d does not exist", team.ID, team.Name, siteID)
				totalOrphaned++
			}
		}

		if len(orphanedSites) == 0 {
			continue
		}

		if *dryRun {
			continue
		}

		// Remove orphaned sites from team with CAS retry loop
		removed := removeOrphanedSites(ctx, etcd, team.ID, orphanedSites)
		totalRemoved += removed
	}

	if *dryRun {
		log.Printf("Dry run complete: found %d orphaned site references", totalOrphaned)
	} else {
		log.Printf("Complete: found %d orphaned, removed %d site references", totalOrphaned, totalRemoved)
	}
}

func removeOrphanedSites(ctx context.Context, etcd *etcdc.Client, teamID uint64, orphanedSites []uint64) int {
	removed := 0

	for {
		team, modRev, err := model.GetTeam(ctx, etcd, teamID)
		if err != nil {
			log.Printf("Failed to get team %d for update: %v", teamID, err)
			return removed
		}
		if team == nil {
			log.Printf("Team %d no longer exists", teamID)
			return removed
		}

		// Remove orphaned sites
		modified := false
		for _, siteID := range orphanedSites {
			if _, exists := team.Sites[siteID]; exists {
				delete(team.Sites, siteID)
				modified = true
			}
		}

		if !modified {
			return removed
		}

		// Marshal and write with CAS
		tb, err := encoding.Mode.Marshal(team)
		if err != nil {
			log.Printf("Failed to marshal team %d: %v", teamID, err)
			return removed
		}

		txnr, err := etcd.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(model.TeamKey(teamID)), "=", modRev)).
			Then(etcdc.OpPut(model.TeamKey(teamID), string(tb))).
			Commit()
		if err != nil {
			log.Printf("Failed to write team %d: %v", teamID, err)
			return removed
		}

		if txnr.Succeeded {
			for _, siteID := range orphanedSites {
				log.Printf("Removed site %d from team %d", siteID, teamID)
				removed++
			}
			return removed
		}

		// Transaction failed due to concurrent modification, retry
		log.Printf("Retrying update for team %d due to concurrent modification", teamID)
	}
}
