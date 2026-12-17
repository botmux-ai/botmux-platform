package store

import (
	"context"
	"testing"
)

// rosterInjectCollection simulates an external-bot registration landing in the
// CAS method's read-to-update window: on the first teams UpdateOne (the CAS
// swap) it appends one bot before delegating, so the snapshot $size filter
// misses. The retry must re-read and converge with the new bot included.
type rosterInjectCollection struct {
	DocumentCollection
	arm      bool
	injected bool
}

func (c *rosterInjectCollection) UpdateOne(ctx context.Context, filter, update Document, upsert bool) (UpdateResult, error) {
	if c.arm && !c.injected {
		c.injected = true
		if _, err := c.DocumentCollection.UpdateOne(ctx, Document{"_id": "t1"},
			Document{"$push": Document{"externalBots": Document{"appId": "cli_y", "registeredBy": "on_owner"}}}, false); err != nil {
			return UpdateResult{}, err
		}
	}
	return c.DocumentCollection.UpdateOne(ctx, filter, update, upsert)
}

type rosterInjectDB struct {
	DocumentDatabase
	teams DocumentCollection
}

func (d *rosterInjectDB) Collection(name string) DocumentCollection {
	if name == collectionTeams {
		return d.teams
	}
	return d.DocumentDatabase.Collection(name)
}

func TestHallCASRetriesOnRosterChangeInWindow(t *testing.T) {
	ctx := context.Background()
	provider := NewMemoryDatabaseProvider()
	db, err := provider.Database(ctx)
	if err != nil {
		t.Fatal(err)
	}
	coll := &rosterInjectCollection{DocumentCollection: db.Collection(collectionTeams)}
	repo := NewDocumentRepository(StaticDatabaseProvider{DB: &rosterInjectDB{DocumentDatabase: db, teams: coll}})

	if err := repo.CreateTeam(ctx, TeamDoc{
		ID: "t1", Name: "T", Members: []string{"on_owner"}, CreatedBy: "on_owner", CreatedAt: 1,
		HallChatID:   "oc_old",
		ExternalBots: []TeamExternalBot{{AppID: "cli_x", RegisteredBy: "on_owner"}},
	}); err != nil {
		t.Fatal(err)
	}
	coll.arm = true

	won, err := repo.CompareAndReplaceTeamHallChatWithOldHallRemovals(ctx, "t1", "oc_old", "oc_new")
	if err != nil || !won {
		t.Fatalf("CAS should win after retry: won=%v err=%v", won, err)
	}
	team, err := repo.GetTeam(ctx, "t1")
	if err != nil {
		t.Fatal(err)
	}
	if team.HallChatID != "oc_new" {
		t.Fatalf("hall = %q, want oc_new", team.HallChatID)
	}
	apps := map[string]bool{}
	for _, r := range team.ExternalBotRemovals {
		if r.ChatID == "oc_old" {
			apps[r.AppID] = true
		}
	}
	if !apps["cli_x"] || !apps["cli_y"] {
		t.Fatalf("retry must include the interleaved bot: %+v", team.ExternalBotRemovals)
	}
}

// rosterABACollection performs a same-length [A]->[B] roster replacement in
// the CAS read-to-write window (remove cli_x, add cli_late). A $size-only
// condition would pass this; the app-id identity condition must miss and retry.
type rosterABACollection struct {
	DocumentCollection
	arm      bool
	injected bool
}

func (c *rosterABACollection) UpdateOne(ctx context.Context, filter, update Document, upsert bool) (UpdateResult, error) {
	if c.arm && !c.injected {
		c.injected = true
		if _, err := c.DocumentCollection.UpdateOne(ctx, Document{"_id": "t1", "externalBots.appId": "cli_x"},
			Document{"$pull": Document{"externalBots": Document{"appId": "cli_x"}}}, false); err != nil {
			return UpdateResult{}, err
		}
		if _, err := c.DocumentCollection.UpdateOne(ctx, Document{"_id": "t1"},
			Document{"$push": Document{"externalBots": Document{"appId": "cli_late", "registeredBy": "on_owner"}}}, false); err != nil {
			return UpdateResult{}, err
		}
	}
	return c.DocumentCollection.UpdateOne(ctx, filter, update, upsert)
}

func TestHallCASRetriesOnSameLengthABASwap(t *testing.T) {
	ctx := context.Background()
	provider := NewMemoryDatabaseProvider()
	db, err := provider.Database(ctx)
	if err != nil {
		t.Fatal(err)
	}
	coll := &rosterABACollection{DocumentCollection: db.Collection(collectionTeams)}
	repo := NewDocumentRepository(StaticDatabaseProvider{DB: &rosterInjectDB{DocumentDatabase: db, teams: coll}})

	if err := repo.CreateTeam(ctx, TeamDoc{
		ID: "t1", Name: "T", Members: []string{"on_owner"}, CreatedBy: "on_owner", CreatedAt: 1,
		HallChatID:   "oc_old",
		ExternalBots: []TeamExternalBot{{AppID: "cli_x", RegisteredBy: "on_owner"}},
	}); err != nil {
		t.Fatal(err)
	}
	coll.arm = true

	won, err := repo.CompareAndReplaceTeamHallChatWithOldHallRemovals(ctx, "t1", "oc_old", "oc_new")
	if err != nil || !won {
		t.Fatalf("CAS should win after ABA retry: won=%v err=%v", won, err)
	}
	team, err := repo.GetTeam(ctx, "t1")
	if err != nil {
		t.Fatal(err)
	}
	apps := map[string]bool{}
	for _, r := range team.ExternalBotRemovals {
		if r.ChatID == "oc_old" {
			apps[r.AppID] = true
		}
	}
	if !apps["cli_late"] {
		t.Fatalf("ABA replacement bot cli_late must be in the old-hall rows: %+v", team.ExternalBotRemovals)
	}
}
