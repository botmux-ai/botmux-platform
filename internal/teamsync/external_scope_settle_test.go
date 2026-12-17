package teamsync

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/botmux-ai/botmux-platform/internal/store"
)

// TestReconcileLegacyEmptyScopeDefaultSafeRevoke covers records written before
// the scope field existed (Scope == ""). Such an intent cannot prove its chat
// origin: it may be a replaced hall or an arbitrary invite. The safe default is
// revocation once the chat is untracked, even when the app is active under a
// fresh registration. Defaulting empty scope to active-preserving would reopen
// the original stale-hall leak.
func TestReconcileLegacyEmptyScopeDefaultSafeRevoke(t *testing.T) {
	f := newHallFixture(t, "oc_hall_new")
	ctx := context.Background()
	// Seed a legacy team whose only addition predates scope and points at the
	// already-replaced old hall. CreateTeam omits an empty scope on the wire,
	// exactly like an old writer.
	legacy := store.TeamDoc{
		ID:         "team_legacy",
		Name:       "Legacy",
		Members:    []string{"on_owner"},
		CreatedBy:  "on_owner",
		CreatedAt:  1,
		HallChatID: "oc_hall_new",
		ExternalBots: []store.TeamExternalBot{
			{AppID: "cli_legacy", Name: "LegacyBot", RegisteredBy: "on_owner", RegisteredAt: 1},
		},
		ExternalBotAdditions: []store.TeamExternalBotAddition{
			{ID: "xra_legacy", AppID: "cli_legacy", ChatID: "oc_hall_old", Scope: ""},
		},
	}
	if err := f.repo.CreateTeam(ctx, legacy); err != nil {
		t.Fatal(err)
	}

	if err := f.service.reconcileExternalBotRemovals(ctx, "team_legacy", true); err != nil {
		t.Fatalf("reconcile legacy intent: %v", err)
	}
	team, err := f.repo.GetTeam(ctx, "team_legacy")
	if err != nil {
		t.Fatal(err)
	}
	if len(team.ExternalBotAdditions) != 0 || len(team.ExternalBotRemovals) != 0 {
		t.Fatalf("legacy intent did not converge: additions=%+v removals=%+v",
			team.ExternalBotAdditions, team.ExternalBotRemovals)
	}
	// The old hall must be evicted, never re-added.
	if calls := f.feishu.find(http.MethodDelete, "/chats/oc_hall_old/members"); len(calls) != 1 ||
		!strings.Contains(calls[0].Body, "cli_legacy") {
		t.Fatalf("legacy empty-scope old-hall DELETE calls = %+v, want one cli_legacy", calls)
	}
	if calls := f.feishu.find(http.MethodPost, "/chats/oc_hall_old/members"); len(calls) != 0 {
		t.Fatalf("legacy empty-scope intent re-added the replaced hall: %+v", calls)
	}
}

// hallCASAtSettleRepository injects a hall identity CAS at the settlement
// seam: immediately before the service commits a hall-bound addition. It
// forwards both the guarded settlement and the legacy generic resolve so the
// same overlap is exercisable against either settlement path.
type hallCASAtSettleRepository struct {
	store.Repository
	once    sync.Once
	from    string
	to      string
	casDone chan struct{}
}

func (r *hallCASAtSettleRepository) swapHall() {
	r.once.Do(func() {
		_, _ = r.Repository.CompareAndSetTeamHallChat(context.Background(), "team1", r.from, r.to)
		close(r.casDone)
	})
}

func (r *hallCASAtSettleRepository) ResolveHallExternalBotAdditionIfCurrent(
	ctx context.Context, teamID string, addition store.TeamExternalBotAddition,
) (bool, error) {
	r.swapHall()
	return r.Repository.ResolveHallExternalBotAdditionIfCurrent(ctx, teamID, addition)
}

func (r *hallCASAtSettleRepository) ResolveTeamExternalBotAdditions(
	ctx context.Context, teamID, chatID string, additions []store.TeamExternalBotAddition,
) error {
	r.swapHall()
	return r.Repository.ResolveTeamExternalBotAdditions(ctx, teamID, chatID, additions)
}

// TestResolveHallAdditionSurvivesCASAtSettle reproduces the final-settlement
// race: the identity check passes while oc_hall_old is current, then the hall
// is CAS-replaced before the settlement commit. The guarded pull must miss and
// the intent must become an unconditional old-hall removal that is drained,
// rather than being dropped by an active-preserving resolve.
func TestResolveHallAdditionSurvivesCASAtSettle(t *testing.T) {
	f := newHallFixture(t, "oc_hall_old")
	ctx := context.Background()
	if err := f.repo.PutTeamExternalBot(ctx, "team1", store.TeamExternalBot{
		AppID: "cli_race", Name: "Race", RegisteredBy: "on_owner", RegisteredAt: 1,
	}); err != nil {
		t.Fatal(err)
	}
	adds, err := f.repo.PrepareTeamExternalBotAdditions(ctx, "team1", "oc_hall_old", []string{"cli_race"})
	if err != nil || len(adds) != 1 || adds[0].Scope != store.ExternalBotAdditionScopeHall {
		t.Fatalf("prepare hall addition: %+v err=%v", adds, err)
	}
	wrapper := &hallCASAtSettleRepository{
		Repository: f.repo, from: "oc_hall_old", to: "oc_hall_new", casDone: make(chan struct{}),
	}
	f.service.repository = wrapper

	if err := f.service.resolveExternalBotAddition(ctx, "team1", adds[0], "test-token"); err != nil {
		t.Fatalf("resolve raced addition: %v", err)
	}
	select {
	case <-wrapper.casDone:
	default:
		t.Fatal("hall CAS was not injected at the settlement seam")
	}

	// The raced intent must have been converted into a durable old-hall removal.
	team, err := f.repo.GetTeam(ctx, "team1")
	if err != nil {
		t.Fatal(err)
	}
	if len(team.ExternalBotAdditions) != 0 {
		t.Fatalf("raced addition was dropped without conversion: %+v", team.ExternalBotAdditions)
	}
	var foundOldHallRemoval bool
	for _, removal := range team.ExternalBotRemovals {
		if removal.AppID == "cli_race" && removal.ChatID == "oc_hall_old" {
			foundOldHallRemoval = true
		}
	}
	if !foundOldHallRemoval {
		t.Fatalf("expected an unconditional oc_hall_old removal after the CAS race: %+v", team.ExternalBotRemovals)
	}

	// Drain the converted removal in the same reconciliation pass shape.
	if err := f.service.reconcileExternalBotRemovals(ctx, "team1", true); err != nil {
		t.Fatalf("drain after raced settle: %v", err)
	}
	team, err = f.repo.GetTeam(ctx, "team1")
	if err != nil {
		t.Fatal(err)
	}
	if len(team.ExternalBotAdditions) != 0 || len(team.ExternalBotRemovals) != 0 {
		t.Fatalf("raced settle did not converge: additions=%+v removals=%+v",
			team.ExternalBotAdditions, team.ExternalBotRemovals)
	}
	if calls := f.feishu.find(http.MethodDelete, "/chats/oc_hall_old/members"); len(calls) != 1 ||
		!strings.Contains(calls[0].Body, "cli_race") {
		t.Fatalf("raced old-hall DELETE calls = %+v, want one cli_race", calls)
	}
}

// TestAddExternalBotsToHallConvertsWhenHallSwapsAtSettle covers the direct hall
// add path (Prepare→Add→settle): if the hall is CAS-replaced during the Feishu
// add, the guarded settle misses and the intent is converted to an old-hall
// removal rather than pulled as a current-hall success.
func TestAddExternalBotsToHallConvertsWhenHallSwapsAtSettle(t *testing.T) {
	f := newHallFixture(t, "oc_hall_old")
	ctx := context.Background()
	if err := f.repo.PutTeamExternalBot(ctx, "team1", store.TeamExternalBot{
		AppID: "cli_hall", Name: "Hall", RegisteredBy: "on_owner", RegisteredAt: 1,
	}); err != nil {
		t.Fatal(err)
	}
	wrapper := &hallCASAtSettleRepository{
		Repository: f.repo, from: "oc_hall_old", to: "oc_hall_new", casDone: make(chan struct{}),
	}
	f.service.repository = wrapper

	if _, err := f.service.addExternalBotsToHall(ctx, "team1", "oc_hall_old", []string{"cli_hall"}); err != nil {
		t.Fatalf("addExternalBotsToHall: %v", err)
	}
	select {
	case <-wrapper.casDone:
	default:
		t.Fatal("hall CAS was not injected at the settle seam")
	}
	team, err := f.repo.GetTeam(ctx, "team1")
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, removal := range team.ExternalBotRemovals {
		if removal.AppID == "cli_hall" && removal.ChatID == "oc_hall_old" {
			found = true
		}
	}
	if !found {
		t.Fatalf("hall swap at settle must enqueue an oc_hall_old removal: %+v", team.ExternalBotRemovals)
	}
	if err := f.service.reconcileExternalBotRemovals(ctx, "team1", true); err != nil {
		t.Fatalf("drain: %v", err)
	}
	if calls := f.feishu.find(http.MethodDelete, "/chats/oc_hall_old/members"); len(calls) != 1 ||
		!strings.Contains(calls[0].Body, "cli_hall") {
		t.Fatalf("old-hall DELETE calls = %+v, want one cli_hall", calls)
	}
}
