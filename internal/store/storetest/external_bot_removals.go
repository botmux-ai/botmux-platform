package storetest

import (
	"testing"

	"github.com/botmux-ai/botmux-platform/internal/store"
)

func testTeamExternalBotRemovals(t *testing.T, db store.DocumentDatabase) {
	ctx := testContext(t)
	repo := store.NewDocumentRepository(provider{db})
	must(t, repo.CreateTeam(ctx, store.TeamDoc{
		ID: "t1", Name: "Team", Members: []string{"u1", "u2"}, CreatedBy: "u1",
		HallChatID: "oc_hall", GroupChatIDs: []string{"oc_task", "oc_task", "oc_other"}, CreatedAt: 1,
	}), "create team")
	must(t, repo.PutTeamExternalBot(ctx, "t1", store.TeamExternalBot{
		AppID: "cli_alpha", Name: "Alpha", RegisteredBy: "u1", RegisteredAt: 100,
	}), "register alpha")
	removed, err := repo.RemoveTeamExternalBot(ctx, "t1", "cli_alpha", "u1", "u1")
	must(t, err, "revoke alpha")
	if !removed {
		t.Fatal("alpha was not removed")
	}
	team, err := repo.GetTeam(ctx, "t1")
	must(t, err, "read queued removals")
	if len(team.ExternalBots) != 0 {
		t.Fatalf("roster still contains alpha: %+v", team.ExternalBots)
	}
	if len(team.ExternalBotRemovals) != 3 {
		t.Fatalf("queued removals = %+v, want hall and two distinct ordinary chats", team.ExternalBotRemovals)
	}
	removalID := team.ExternalBotRemovals[0].ID
	if removalID == "" {
		t.Fatal("removal has no epoch ID")
	}
	for _, removal := range team.ExternalBotRemovals {
		if removal.AppID != "cli_alpha" || removal.ID != removalID {
			t.Fatalf("removal epoch/app mismatch: %+v", removal)
		}
	}
	must(t, repo.CompleteTeamExternalBotRemoval(ctx, "t1", removalID, "cli_alpha", "oc_hall"), "ack hall")
	must(t, repo.CompleteTeamExternalBotRemoval(ctx, "t1", removalID, "cli_alpha", "oc_hall"), "ack hall again")
	team, err = repo.GetTeam(ctx, "t1")
	must(t, err, "read after ack")
	if len(team.ExternalBotRemovals) != 2 {
		t.Fatalf("removals after idempotent ack = %+v", team.ExternalBotRemovals)
	}
	for _, removal := range team.ExternalBotRemovals {
		must(t, repo.CompleteTeamExternalBotRemoval(ctx, "t1", removal.ID, removal.AppID, removal.ChatID), "ack remaining")
	}

	// A leave-style batch queues each app with a distinct epoch ID.
	for _, appID := range []string{"cli_beta", "cli_gamma"} {
		must(t, repo.PutTeamExternalBot(ctx, "t1", store.TeamExternalBot{AppID: appID, Name: appID, RegisteredBy: "u1", RegisteredAt: 200}), "register batch")
	}
	must(t, repo.RemoveTeamExternalBotsBy(ctx, "t1", "u1"), "batch cleanup")
	team, err = repo.GetTeam(ctx, "t1")
	must(t, err, "read batch removals")
	if len(team.ExternalBotRemovals) != 6 {
		t.Fatalf("batch removals = %d, want 6", len(team.ExternalBotRemovals))
	}
	ids := map[string]bool{}
	for _, removal := range team.ExternalBotRemovals {
		ids[removal.ID] = true
		must(t, repo.CompleteTeamExternalBotRemoval(ctx, "t1", removal.ID, removal.AppID, removal.ChatID), "ack batch")
	}
	if len(ids) != 2 {
		t.Fatalf("batch epoch IDs = %v, want one per app", ids)
	}

	// Completing an older revoke/re-register/revoke cycle must not acknowledge
	// the newer cycle for the same app and chat.
	must(t, repo.PutTeamExternalBot(ctx, "t1", store.TeamExternalBot{AppID: "cli_cycle", Name: "Cycle 1", RegisteredBy: "u1", RegisteredAt: 250}), "register cycle 1")
	must(t, repo.RemoveTeamExternalBotsBy(ctx, "t1", "u1"), "revoke cycle 1")
	team, err = repo.GetTeam(ctx, "t1")
	must(t, err, "read cycle 1")
	oldRemovals := append([]store.TeamExternalBotRemoval(nil), team.ExternalBotRemovals...)
	must(t, repo.PutTeamExternalBot(ctx, "t1", store.TeamExternalBot{AppID: "cli_cycle", Name: "Cycle 2", RegisteredBy: "u1", RegisteredAt: 260}), "register cycle 2")
	must(t, repo.RemoveTeamExternalBotsBy(ctx, "t1", "u1"), "revoke cycle 2")
	for _, removal := range oldRemovals {
		must(t, repo.CompleteTeamExternalBotRemoval(ctx, "t1", removal.ID, removal.AppID, removal.ChatID), "ack only old cycle")
	}
	team, err = repo.GetTeam(ctx, "t1")
	must(t, err, "read cycle 2")
	if len(team.ExternalBotRemovals) != 3 {
		t.Fatalf("old acknowledgement deleted newer cleanup: %+v", team.ExternalBotRemovals)
	}
	for _, removal := range team.ExternalBotRemovals {
		if removal.ID == oldRemovals[0].ID {
			t.Fatalf("old cleanup epoch was not acknowledged: %+v", removal)
		}
		must(t, repo.CompleteTeamExternalBotRemoval(ctx, "t1", removal.ID, removal.AppID, removal.ChatID), "ack new cycle")
	}

	// The post-leave pass is fenced to the old non-member epoch. A rejoin and
	// new registration must survive it; a later real leave must still clean up.
	must(t, repo.PutTeamExternalBot(ctx, "t1", store.TeamExternalBot{AppID: "cli_epoch", Name: "Epoch", RegisteredBy: "u2", RegisteredAt: 300}), "register epoch")
	must(t, repo.RemoveTeamMember(ctx, "t1", "u2"), "first leave")
	must(t, repo.AddTeamMember(ctx, "t1", "u2"), "rejoin")
	must(t, repo.PutTeamExternalBot(ctx, "t1", store.TeamExternalBot{AppID: "cli_epoch", Name: "New epoch", RegisteredBy: "u2", RegisteredAt: 400}), "new epoch registration")
	must(t, repo.RemoveTeamExternalBotsByWhileNonMember(ctx, "t1", "u2"), "stale second pass after rejoin")
	team, err = repo.GetTeam(ctx, "t1")
	must(t, err, "read new epoch")
	if len(team.ExternalBots) != 1 || team.ExternalBots[0].Name != "New epoch" {
		t.Fatalf("stale cleanup deleted the new epoch: %+v", team.ExternalBots)
	}
	if len(team.ExternalBotRemovals) != 0 {
		t.Fatalf("stale cleanup queued new-epoch evictions: %+v", team.ExternalBotRemovals)
	}
	must(t, repo.RemoveTeamMember(ctx, "t1", "u2"), "second leave")
	must(t, repo.RemoveTeamExternalBotsByWhileNonMember(ctx, "t1", "u2"), "real second pass")
	team, err = repo.GetTeam(ctx, "t1")
	must(t, err, "read second leave")
	if len(team.ExternalBots) != 0 || len(team.ExternalBotRemovals) != 3 {
		t.Fatalf("real non-member cleanup failed: bots=%+v removals=%+v", team.ExternalBots, team.ExternalBotRemovals)
	}

	// Seeded documents use the same physical schema as the atomic queue write.
	seededRemoval := store.TeamExternalBotRemoval{ID: "xrm_seed", AppID: "cli_seed", ChatID: "oc_seed"}
	seededAddition := store.TeamExternalBotAddition{ID: "xra_seed", AppID: "cli_seed_add", ChatID: "oc_seed_add"}
	must(t, repo.CreateTeam(ctx, store.TeamDoc{ID: "t2", Name: "Seeded", Members: []string{"u1"}, CreatedBy: "u1",
		ExternalBotRemovals: []store.TeamExternalBotRemoval{seededRemoval}, ExternalBotAdditions: []store.TeamExternalBotAddition{seededAddition}}), "create seeded")
	seeded, err := repo.GetTeam(ctx, "t2")
	must(t, err, "read seeded")
	wantEqual(t, seeded.ExternalBotRemovals, []store.TeamExternalBotRemoval{seededRemoval}, "seeded removals")
	wantEqual(t, seeded.ExternalBotAdditions, []store.TeamExternalBotAddition{seededAddition}, "seeded additions")
}
