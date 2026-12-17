package teamsync

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/botmux-ai/botmux-platform/internal/store"
)

// TestReconcileConvergesStaleHallAdditionAndDrainsRemovals: after a hall is
// CAS-replaced, an addition intent bound to the dead old hall keeps returning
// an invalid id list. The reconcile must converge that intent without calling
// the dead chat and still drain every durable removal of the team instead of
// aborting on the first stale addition.
func TestReconcileConvergesStaleHallAdditionAndDrainsRemovals(t *testing.T) {
	// Start with the old hall so the intent is recorded with hall scope.
	f := newHallFixture(t, "oc_hall_old")
	ctx := context.Background()
	if err := f.repo.AddTeamGroupChat(ctx, "team1", "oc_task"); err != nil {
		t.Fatal(err)
	}
	if err := f.repo.PutTeamExternalBot(ctx, "team1", store.TeamExternalBot{
		AppID: "cli_stale", Name: "Stale", RegisteredBy: "on_owner", RegisteredAt: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.repo.PutTeamExternalBot(ctx, "team1", store.TeamExternalBot{
		AppID: "cli_gone", Name: "Gone", RegisteredBy: "on_owner", RegisteredAt: 2,
	}); err != nil {
		t.Fatal(err)
	}
	// Crash-window intent created while oc_hall_old was the current hall.
	stale, err := f.repo.PrepareTeamExternalBotAdditions(ctx, "team1", "oc_hall_old", []string{"cli_stale"})
	if err != nil || len(stale) != 1 || stale[0].Scope != store.ExternalBotAdditionScopeHall {
		t.Fatalf("prepare stale hall addition: %+v err=%v", stale, err)
	}
	// The hall is then CAS-replaced; oc_hall_old is now untracked.
	if won, err := f.repo.CompareAndSetTeamHallChat(ctx, "team1", "oc_hall_old", "oc_hall_new"); err != nil || !won {
		t.Fatalf("replace hall: won=%v err=%v", won, err)
	}
	// Removing the second bot after the replacement enqueues evictions for the
	// new hall and the ordinary group; these must still be drained.
	if removed, err := f.repo.RemoveTeamExternalBot(ctx, "team1", "cli_gone", "on_owner", "on_owner"); err != nil || !removed {
		t.Fatalf("remove cli_gone: removed=%v err=%v", removed, err)
	}

	if err := f.service.reconcileExternalBotRemovals(ctx, "team1", true); err != nil {
		t.Fatalf("reconcile must converge stale addition and drain removals, got %v", err)
	}
	team, err := f.repo.GetTeam(ctx, "team1")
	if err != nil {
		t.Fatal(err)
	}
	if len(team.ExternalBotAdditions) != 0 {
		t.Fatalf("stale addition intent survived: %+v", team.ExternalBotAdditions)
	}
	if len(team.ExternalBotRemovals) != 0 {
		t.Fatalf("durable removals starved: %+v", team.ExternalBotRemovals)
	}
	// The dead hall must not be contacted for a moot add; it is evicted via
	// DELETE because the hall-scoped intent converted to an unconditional removal.
	if calls := f.feishu.find(http.MethodPost, "/chats/oc_hall_old/members"); len(calls) != 0 {
		t.Fatalf("stale hall was still added to: %+v", calls)
	}
	if calls := f.feishu.find(http.MethodDelete, "/chats/oc_hall_old/members"); len(calls) != 1 || !strings.Contains(calls[0].Body, "cli_stale") {
		t.Fatalf("stale hall eviction calls = %+v, want one delete of cli_stale", calls)
	}
	// The ordinary-group eviction was actually performed, proving the queue was
	// not starved by the stale addition.
	taskCalls := f.feishu.find(http.MethodDelete, "/chats/oc_task/members")
	if len(taskCalls) != 1 || !strings.Contains(taskCalls[0].Body, "cli_gone") {
		t.Fatalf("oc_task removal calls = %+v, want one delete of cli_gone", taskCalls)
	}
}

// TestReconcileDrainsRemovalsWhenAdditionRefuses ensures a single addition
// that Feishu keeps refusing is retained for retry and reported, but does not
// block later additions or the durable removal queue.
func TestReconcileDrainsRemovalsWhenAdditionRefuses(t *testing.T) {
	f := newHallFixture(t, "oc_hall")
	ctx := context.Background()
	if err := f.repo.AddTeamGroupChat(ctx, "team1", "oc_task"); err != nil {
		t.Fatal(err)
	}
	if err := f.repo.PutTeamExternalBot(ctx, "team1", store.TeamExternalBot{
		AppID: "cli_bad", Name: "Bad", RegisteredBy: "on_owner", RegisteredAt: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.repo.PrepareTeamExternalBotAdditions(ctx, "team1", "oc_hall", []string{"cli_bad"}); err != nil {
		t.Fatal(err)
	}
	if err := f.repo.PutTeamExternalBot(ctx, "team1", store.TeamExternalBot{
		AppID: "cli_gone", Name: "Gone", RegisteredBy: "on_owner", RegisteredAt: 2,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.repo.RemoveTeamExternalBot(ctx, "team1", "cli_gone", "on_owner", "on_owner"); err != nil {
		t.Fatal(err)
	}
	// Every add to the current hall is refused.
	f.feishu.invalidAddChat = "oc_hall"

	if err := f.service.reconcileExternalBotRemovals(ctx, "team1", true); err == nil {
		t.Fatal("expected the refusing addition to be reported")
	}
	team, err := f.repo.GetTeam(ctx, "team1")
	if err != nil {
		t.Fatal(err)
	}
	if len(team.ExternalBotRemovals) != 0 {
		t.Fatalf("removals blocked by a failing addition: %+v", team.ExternalBotRemovals)
	}
	var kept bool
	for _, addition := range team.ExternalBotAdditions {
		if addition.AppID == "cli_bad" {
			kept = true
		}
	}
	if !kept {
		t.Fatalf("permanently refused addition should be retained for retry: %+v", team.ExternalBotAdditions)
	}
	if calls := f.feishu.find(http.MethodDelete, "/chats/oc_task/members"); len(calls) != 1 {
		t.Fatalf("ordinary-group removal not attempted: %+v", calls)
	}
}

// TestReconcileUntrackedRemovalAcksOnlyConfirmedDeletedChat tightens the
// replaced-hall handling: an untracked old hall is settled only on Feishu
// 232009 (chat does not exist). 232001/232002 (no permission / bot not in
// chat) leave the chat possibly alive with the revoked bot still in it, so the
// durable removal must be retained for retry.
func TestReconcileUntrackedRemovalAcksOnlyConfirmedDeletedChat(t *testing.T) {
	cases := []struct {
		name    string
		code    int
		wantAck bool
	}{
		{name: "deleted 232009", code: 232009, wantAck: true},
		{name: "no permission 232001", code: 232001, wantAck: false},
		{name: "bot not in chat 232002", code: 232002, wantAck: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newHallFixture(t, "oc_hall_old")
			ctx := context.Background()
			if err := f.repo.PutTeamExternalBot(ctx, "team1", store.TeamExternalBot{
				AppID: "cli_gone", Name: "Gone", RegisteredBy: "on_owner", RegisteredAt: 1,
			}); err != nil {
				t.Fatal(err)
			}
			if removed, err := f.repo.RemoveTeamExternalBot(ctx, "team1", "cli_gone", "on_owner", "on_owner"); err != nil || !removed {
				t.Fatalf("remove: removed=%v err=%v", removed, err)
			}
			// Hall CAS-replaced: oc_hall_old is now untracked.
			if won, err := f.repo.CompareAndSetTeamHallChat(ctx, "team1", "oc_hall_old", "oc_hall_new"); err != nil || !won {
				t.Fatalf("replace hall: won=%v err=%v", won, err)
			}
			f.feishu.chatStatusCodes = map[string]int{"oc_hall_old": tc.code}

			err := f.service.reconcileExternalBotRemovals(ctx, "team1", true)
			team, gerr := f.repo.GetTeam(ctx, "team1")
			if gerr != nil {
				t.Fatal(gerr)
			}
			if tc.wantAck {
				if err != nil {
					t.Fatalf("confirmed-deleted chat should settle, got %v", err)
				}
				if len(team.ExternalBotRemovals) != 0 {
					t.Fatalf("removal should be acked: %+v", team.ExternalBotRemovals)
				}
			} else {
				if err == nil {
					t.Fatal("inaccessible old hall must retain the removal and report failure")
				}
				if len(team.ExternalBotRemovals) != 1 {
					t.Fatalf("removal must be retained for retry, got %+v", team.ExternalBotRemovals)
				}
			}
		})
	}
}

// TestReconcileActiveUntrackedAdditionConvertsToUnconditionalRemoval: an
// addition intent bound to a replaced hall must be revoked unconditionally
// even when the app is active under a fresh registration. Settling it via the
// current roster would clear the obligation while the old-hall membership
// survives.
func TestReconcileActiveUntrackedAdditionConvertsToUnconditionalRemoval(t *testing.T) {
	f := newHallFixture(t, "oc_hall_old")
	ctx := context.Background()
	// cli_stale is active in the current roster ...
	if err := f.repo.PutTeamExternalBot(ctx, "team1", store.TeamExternalBot{
		AppID: "cli_stale", Name: "Stale", RegisteredBy: "on_owner", RegisteredAt: 1,
	}); err != nil {
		t.Fatal(err)
	}
	// ... and its pending addition was recorded while oc_hall_old was the hall.
	if _, err := f.repo.PrepareTeamExternalBotAdditions(ctx, "team1", "oc_hall_old", []string{"cli_stale"}); err != nil {
		t.Fatal(err)
	}
	// The hall is then replaced; the bot stays active under the new roster.
	if won, err := f.repo.CompareAndSetTeamHallChat(ctx, "team1", "oc_hall_old", "oc_hall_new"); err != nil || !won {
		t.Fatalf("replace hall: won=%v err=%v", won, err)
	}

	if err := f.service.reconcileExternalBotRemovals(ctx, "team1", true); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	team, err := f.repo.GetTeam(ctx, "team1")
	if err != nil {
		t.Fatal(err)
	}
	if len(team.ExternalBotAdditions) != 0 || len(team.ExternalBotRemovals) != 0 {
		t.Fatalf("queues not drained: additions=%+v removals=%+v", team.ExternalBotAdditions, team.ExternalBotRemovals)
	}
	// The old hall (default fake status = accessible) must receive the eviction.
	calls := f.feishu.find(http.MethodDelete, "/chats/oc_hall_old/members")
	if len(calls) != 1 || !strings.Contains(calls[0].Body, "cli_stale") {
		t.Fatalf("old-hall eviction calls = %+v, want one delete of cli_stale", calls)
	}
}

// TestReconcileArbitraryGroupInviteIsNotUnconditionallyRevoked covers the
// scope distinction: an explicit invite to a chat outside HallChatID and
// GroupChatIDs is a legitimate arbitrary-group membership. While the app is
// active the intent settles without a removal, even though the chat is
// untracked.
func TestReconcileArbitraryGroupInviteIsNotUnconditionallyRevoked(t *testing.T) {
	f := newHallFixture(t, "oc_hall")
	ctx := context.Background()
	if err := f.repo.PutTeamExternalBot(ctx, "team1", store.TeamExternalBot{
		AppID: "cli_arb", Name: "Arb", RegisteredBy: "on_owner", RegisteredAt: 1,
	}); err != nil {
		t.Fatal(err)
	}
	adds, err := f.repo.PrepareTeamExternalBotAdditions(ctx, "team1", "oc_arbitrary", []string{"cli_arb"})
	if err != nil || len(adds) != 1 {
		t.Fatalf("prepare arbitrary addition: %+v err=%v", adds, err)
	}
	if adds[0].Scope != store.ExternalBotAdditionScopeArbitrary {
		t.Fatalf("scope = %q, want arbitrary", adds[0].Scope)
	}

	if err := f.service.reconcileExternalBotRemovals(ctx, "team1", true); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	team, err := f.repo.GetTeam(ctx, "team1")
	if err != nil {
		t.Fatal(err)
	}
	if len(team.ExternalBotAdditions) != 0 || len(team.ExternalBotRemovals) != 0 {
		t.Fatalf("arbitrary invite should settle with no removal: additions=%+v removals=%+v", team.ExternalBotAdditions, team.ExternalBotRemovals)
	}
	if calls := f.feishu.find(http.MethodDelete, "/chats/oc_arbitrary/members"); len(calls) != 0 {
		t.Fatalf("legitimate arbitrary invite was revoked: %+v", calls)
	}
}

// TestReconcileDrainsRemovalsBeforeSlowAdditions: slow Feishu add calls must
// not consume the budget before durable removals. With additions-first
// ordering a tight deadline starves every eviction; with removals-first the
// DELETEs are issued before any slow add.
func TestReconcileDrainsRemovalsBeforeSlowAdditions(t *testing.T) {
	f := newHallFixture(t, "oc_hall")
	ctx := context.Background()
	if err := f.repo.AddTeamGroupChat(ctx, "team1", "oc_task"); err != nil {
		t.Fatal(err)
	}
	// Three active bots with pending additions; their add calls are slow.
	for _, app := range []string{"cli_add1", "cli_add2", "cli_add3"} {
		if err := f.repo.PutTeamExternalBot(ctx, "team1", store.TeamExternalBot{
			AppID: app, Name: app, RegisteredBy: "on_owner", RegisteredAt: 1,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := f.repo.PrepareTeamExternalBotAdditions(ctx, "team1", "oc_hall", []string{app}); err != nil {
			t.Fatal(err)
		}
	}
	// Two removed bots with durable removals (hall + ordinary group).
	for _, app := range []string{"cli_gone1", "cli_gone2"} {
		if err := f.repo.PutTeamExternalBot(ctx, "team1", store.TeamExternalBot{
			AppID: app, Name: app, RegisteredBy: "on_owner", RegisteredAt: 2,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := f.repo.RemoveTeamExternalBot(ctx, "team1", app, "on_owner", "on_owner"); err != nil {
			t.Fatal(err)
		}
	}
	f.feishu.addDelay = 5 * time.Second

	shortCtx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	_ = f.service.reconcileExternalBotRemovals(shortCtx, "team1", true)

	taskDeletes := f.feishu.find(http.MethodDelete, "/chats/oc_task/members")
	if len(taskDeletes) != 2 {
		t.Fatalf("slow additions starved removals: oc_task deletes = %d, want 2 (%+v)", len(taskDeletes), taskDeletes)
	}
	body := taskDeletes[0].Body + taskDeletes[1].Body
	if !strings.Contains(body, "cli_gone1") || !strings.Contains(body, "cli_gone2") {
		t.Fatalf("oc_task deletes missing gone bots: %s", body)
	}
}

// TestReconcileRepairsHallWhenQueuesEmpty: an empty addition/removal queue
// with active external bots must still run the hall-repair add path.
func TestReconcileRepairsHallWhenQueuesEmpty(t *testing.T) {
	f := newHallFixture(t, "oc_hall")
	ctx := context.Background()
	if err := f.repo.PutTeamExternalBot(ctx, "team1", store.TeamExternalBot{
		AppID: "cli_active", Name: "Active", RegisteredBy: "on_owner", RegisteredAt: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.service.reconcileExternalBotRemovals(ctx, "team1", true); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	calls := f.feishu.find(http.MethodPost, "/chats/oc_hall/members")
	if len(calls) == 0 || !strings.Contains(calls[0].Body, "cli_active") {
		t.Fatalf("active hall repair POST missing: %+v", calls)
	}
}

// TestReconcileSettlesTrackedGroupRemovalOnDeletedChat ensures a DELETE that
// answers 232009 (chat gone) settles the tracked-group removal instead of
// retrying forever; 232001/232002 must stay durable.
func TestReconcileTrackedGroupDeleteStatusCode(t *testing.T) {
	cases := []struct {
		name    string
		code    int
		wantAck bool
	}{
		{name: "deleted 232009", code: 232009, wantAck: true},
		{name: "no permission 232001", code: 232001, wantAck: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newHallFixture(t, "oc_hall")
			ctx := context.Background()
			if err := f.repo.AddTeamGroupChat(ctx, "team1", "oc_task"); err != nil {
				t.Fatal(err)
			}
			if err := f.repo.PutTeamExternalBot(ctx, "team1", store.TeamExternalBot{
				AppID: "cli_gone", Name: "Gone", RegisteredBy: "on_owner", RegisteredAt: 1,
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := f.repo.RemoveTeamExternalBot(ctx, "team1", "cli_gone", "on_owner", "on_owner"); err != nil {
				t.Fatal(err)
			}
			f.feishu.removeStatusCodes = map[string]int{"oc_task": tc.code}

			err := f.service.reconcileExternalBotRemovals(ctx, "team1", true)
			team, gerr := f.repo.GetTeam(ctx, "team1")
			if gerr != nil {
				t.Fatal(gerr)
			}
			var taskPending int
			for _, r := range team.ExternalBotRemovals {
				if r.ChatID == "oc_task" {
					taskPending++
				}
			}
			if tc.wantAck {
				if err != nil {
					t.Fatalf("232009 should settle, got %v", err)
				}
				if taskPending != 0 {
					t.Fatalf("oc_task removal should be acked: %+v", team.ExternalBotRemovals)
				}
			} else {
				if err == nil {
					t.Fatal("232001 DELETE must be reported for retry")
				}
				if taskPending != 1 {
					t.Fatalf("oc_task removal must remain durable, pending=%d all=%+v", taskPending, team.ExternalBotRemovals)
				}
			}
		})
	}
}

// TestUnvisitedRemovalRowsDistinguishesSharedID covers the row-level identity
// fix: one removal ID is shared by a bot's hall and group rows, so filtering by
// ID alone would skip the unvisited chat row.
func TestUnvisitedRemovalRowsDistinguishesSharedID(t *testing.T) {
	sharedID := "xrm_shared"
	rows := []store.TeamExternalBotRemoval{
		{ID: sharedID, AppID: "cli_x", ChatID: "oc_hall"},
		{ID: sharedID, AppID: "cli_x", ChatID: "oc_group"},
	}
	visited := map[string]struct{}{
		removalRowKey(rows[0]): {}, // only the hall row was visited
	}
	pending := unvisitedRemovalRows(rows, visited)
	if len(pending) != 1 || pending[0].ChatID != "oc_group" {
		t.Fatalf("unvisited rows = %+v, want only oc_group", pending)
	}
}
