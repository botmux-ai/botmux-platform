package storetest

import (
	"testing"

	"github.com/botmux-ai/botmux-platform/internal/store"
)

func testTeamGroupBotGuards(t *testing.T, db store.DocumentDatabase) {
	ctx := testContext(t)
	repo := store.NewDocumentRepository(provider{db})
	must(t, repo.CreateTeam(ctx, store.TeamDoc{
		ID: "t1", Name: "Team", Members: []string{"u1"}, CreatedBy: "u1",
		HallChatID: "oc_hall", GroupChatIDs: []string{"oc_existing"}, CreatedAt: 1,
	}), "create team")
	must(t, repo.PutTeamExternalBot(ctx, "t1", store.TeamExternalBot{AppID: "cli_late", Name: "Late", RegisteredBy: "u1", RegisteredAt: 1}), "register late bot")
	must(t, repo.RemoveTeamExternalBotsBy(ctx, "t1", "u1"), "revoke before late group association")
	team, err := repo.GetTeam(ctx, "t1")
	must(t, err, "read initial revocations")
	for _, removal := range team.ExternalBotRemovals {
		must(t, repo.CompleteTeamExternalBotRemoval(ctx, "t1", removal.ID, removal.AppID, removal.ChatID), "drain initial revocations")
	}

	// The Feishu group was created while the bot was active, but its chatID is
	// persisted only after revocation. The guarded association must re-queue it.
	must(t, repo.AddTeamGroupChatWithBotGuard(ctx, "t1", "oc_new", []string{"cli_late"}), "late group association")
	team, err = repo.GetTeam(ctx, "t1")
	must(t, err, "read late association")
	if !containsString(team.GroupChatIDs, "oc_new") || len(team.ExternalBotRemovals) != 1 || team.ExternalBotRemovals[0].ChatID != "oc_new" {
		t.Fatalf("late group was not guarded: groups=%v removals=%+v", team.GroupChatIDs, team.ExternalBotRemovals)
	}
	must(t, repo.CompleteTeamExternalBotRemoval(ctx, "t1", team.ExternalBotRemovals[0].ID, "cli_late", "oc_new"), "ack late removal")

	// Active registrations are associated without creating a removal. Once
	// revoked, resolving their pre-persisted add intent creates one for that chat.
	must(t, repo.PutTeamExternalBot(ctx, "t1", store.TeamExternalBot{AppID: "cli_live", Name: "Live", RegisteredBy: "u1", RegisteredAt: 2}), "register live bot")
	must(t, repo.AddTeamGroupChatWithBotGuard(ctx, "t1", "oc_active", []string{"cli_live"}), "active group association")
	activeAdds, err := repo.PrepareTeamExternalBotAdditions(ctx, "t1", "oc_active", []string{"cli_live"})
	must(t, err, "prepare active addition")
	must(t, repo.ResolveTeamExternalBotAdditions(ctx, "t1", "oc_active", activeAdds), "resolve active addition")
	team, err = repo.GetTeam(ctx, "t1")
	must(t, err, "read resolved active addition")
	if len(team.ExternalBotAdditions) != 0 || len(team.ExternalBotRemovals) != 0 {
		t.Fatalf("active addition did not clear cleanly: additions=%+v removals=%+v", team.ExternalBotAdditions, team.ExternalBotRemovals)
	}
	inFlight, err := repo.PrepareTeamExternalBotAdditions(ctx, "t1", "oc_active", []string{"cli_live"})
	must(t, err, "prepare add-members intent")
	if len(inFlight) != 1 {
		t.Fatalf("prepared additions = %+v, want one", inFlight)
	}
	team, err = repo.GetTeam(ctx, "t1")
	must(t, err, "read active guards")
	if len(team.ExternalBotRemovals) != 0 {
		t.Fatalf("active bot was incorrectly queued: %+v", team.ExternalBotRemovals)
	}
	must(t, repo.RemoveTeamExternalBotsBy(ctx, "t1", "u1"), "revoke live bot")
	team, err = repo.GetTeam(ctx, "t1")
	must(t, err, "read live revocations")
	for _, removal := range team.ExternalBotRemovals {
		must(t, repo.CompleteTeamExternalBotRemoval(ctx, "t1", removal.ID, removal.AppID, removal.ChatID), "drain live revocations")
	}
	must(t, repo.ResolveTeamExternalBotAdditions(ctx, "t1", "oc_active", inFlight), "late add-members guard")
	team, err = repo.GetTeam(ctx, "t1")
	must(t, err, "read late add-members guard")
	if len(team.ExternalBotRemovals) != 1 || team.ExternalBotRemovals[0].ChatID != "oc_active" || len(team.ExternalBotAdditions) != 0 {
		t.Fatalf("late add-members bot was not queued: removals=%+v additions=%+v", team.ExternalBotRemovals, team.ExternalBotAdditions)
	}
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
