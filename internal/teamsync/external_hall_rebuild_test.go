package teamsync

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/botmux-ai/botmux-platform/internal/store"
)

// TestSyncHallRebuildQueuesOldHallEviction: when the rebuild path treats the
// old hall as gone (232002 collapses to ChatGone) but the chat is still alive,
// the hall-replacement CAS must atomically leave unconditional old-hall
// removal obligations. Otherwise an addition intent that settled just before
// the swap leaves the external bot as a live member of the abandoned hall with
// no durable row, so a later revocation never enumerates that chat.
func TestSyncHallRebuildQueuesOldHallEviction(t *testing.T) {
	f := newHallFixture(t, "oc_hall_old")
	ctx := context.Background()
	if err := f.repo.PutTeamExternalBot(ctx, "team1", store.TeamExternalBot{
		AppID: "cli_x", Name: "X", RegisteredBy: "on_owner", RegisteredAt: 1,
	}); err != nil {
		t.Fatal(err)
	}
	// The add to the old hall is rejected as invalid ...
	f.feishu.invalidAddChat = "oc_hall_old"
	// ... and the platform cannot read the old chat (232002) -> rebuild.
	f.feishu.chatStatusCodes = map[string]int{"oc_hall_old": 232002}

	if err := f.service.SyncHallMembers(ctx, "team1", []string{"cli_x"}, nil); err != nil {
		t.Fatalf("SyncHallMembers: %v", err)
	}
	team, err := f.repo.GetTeam(ctx, "team1")
	if err != nil {
		t.Fatal(err)
	}
	if team.HallChatID != "oc_built" {
		t.Fatalf("hall should have been rebuilt to oc_built, got %q", team.HallChatID)
	}
	var oldHallRow bool
	for _, removal := range team.ExternalBotRemovals {
		if removal.AppID == "cli_x" && removal.ChatID == "oc_hall_old" {
			oldHallRow = true
		}
	}
	if !oldHallRow {
		t.Fatalf("rebuild CAS must queue an unconditional oc_hall_old removal: %+v", team.ExternalBotRemovals)
	}
	// While the old chat stays inaccessible the row is retained, not deleted.
	if calls := f.feishu.find(http.MethodDelete, "/chats/oc_hall_old/members"); len(calls) != 0 {
		t.Fatalf("inaccessible old hall must not be DELETE-acked: %+v", calls)
	}

	// Once access is restored, the durable obligation evicts the bot.
	f.feishu.mu.Lock()
	delete(f.feishu.chatStatusCodes, "oc_hall_old")
	f.feishu.mu.Unlock()
	if err := f.service.reconcileExternalBotRemovals(ctx, "team1", true); err != nil {
		t.Fatalf("reconcile after access restored: %v", err)
	}
	team, err = f.repo.GetTeam(ctx, "team1")
	if err != nil {
		t.Fatal(err)
	}
	for _, removal := range team.ExternalBotRemovals {
		if removal.ChatID == "oc_hall_old" {
			t.Fatalf("old-hall removal should settle after eviction: %+v", team.ExternalBotRemovals)
		}
	}
	calls := f.feishu.find(http.MethodDelete, "/chats/oc_hall_old/members")
	if len(calls) != 1 || !strings.Contains(calls[0].Body, "cli_x") {
		t.Fatalf("old-hall DELETE calls = %+v, want one cli_x", calls)
	}
}

// lateRegisterAtCASRepository blocks the hall-replacement CAS until the test has
// registered an additional bot, then delegates to the real method. It models a
// registration completing after CreateGroup's pre-create snapshot but before
// the CAS linearization point.
type lateRegisterAtCASRepository struct {
	store.Repository
	t       *testing.T
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (r *lateRegisterAtCASRepository) CompareAndReplaceTeamHallChatWithOldHallRemovals(
	ctx context.Context, teamID, expected, replacement string,
) (bool, error) {
	r.once.Do(func() { close(r.started) })
	<-r.release
	if err := r.Repository.PutTeamExternalBot(context.Background(), teamID, store.TeamExternalBot{
		AppID: "cli_y", Name: "Y", RegisteredBy: "on_owner", RegisteredAt: 2,
	}); err != nil {
		r.t.Fatalf("late register cli_y: %v", err)
	}
	return r.Repository.CompareAndReplaceTeamHallChatWithOldHallRemovals(ctx, teamID, expected, replacement)
}

// TestSyncHallRebuildCASCoversBotRegisteredLate: the rebuild CAS must read the
// freshest external-bot set inside the CAS call, so a bot registered while the
// CAS is parked (after the pre-create snapshot) still receives an unconditional
// old-hall removal instead of orphaning in the abandoned chat.
func TestSyncHallRebuildCASCoversBotRegisteredLate(t *testing.T) {
	f := newHallFixture(t, "oc_hall_old")
	ctx := context.Background()
	if err := f.repo.PutTeamExternalBot(ctx, "team1", store.TeamExternalBot{
		AppID: "cli_x", Name: "X", RegisteredBy: "on_owner", RegisteredAt: 1,
	}); err != nil {
		t.Fatal(err)
	}
	f.feishu.invalidAddChat = "oc_hall_old"
	f.feishu.chatStatusCodes = map[string]int{"oc_hall_old": 232002}

	wrapper := &lateRegisterAtCASRepository{
		Repository: f.repo, t: t, started: make(chan struct{}), release: make(chan struct{}),
	}
	f.service.repository = wrapper
	done := make(chan error, 1)
	go func() { done <- f.service.SyncHallMembers(ctx, "team1", []string{"cli_x"}, nil) }()

	select {
	case <-wrapper.started:
	case <-time.After(2 * time.Second):
		t.Fatal("rebuild CAS was not reached")
	}
	// cli_y is registered while the CAS is parked; the wrapper performs the
	// registration immediately before delegating to the real CAS.
	close(wrapper.release)
	if err := <-done; err != nil {
		t.Fatalf("SyncHallMembers: %v", err)
	}

	team, err := f.repo.GetTeam(ctx, "team1")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"cli_x": false, "cli_y": false}
	for _, removal := range team.ExternalBotRemovals {
		if removal.ChatID == "oc_hall_old" {
			if _, ok := want[removal.AppID]; ok {
				want[removal.AppID] = true
			}
		}
	}
	for app, found := range want {
		if !found {
			t.Fatalf("CAS must queue an oc_hall_old removal for late-registered %s: %+v", app, team.ExternalBotRemovals)
		}
	}
}

// registerAfterCASRepository performs the real swap, then registers a bot that
// only becomes visible after the CAS method's baseline roster read/write. The
// service's post-win top-up must still enqueue that bot's old-hall removal.
type registerAfterCASRepository struct {
	store.Repository
	t *testing.T
}

func (r *registerAfterCASRepository) CompareAndReplaceTeamHallChatWithOldHallRemovals(
	ctx context.Context, teamID, expected, replacement string,
) (bool, error) {
	won, err := r.Repository.CompareAndReplaceTeamHallChatWithOldHallRemovals(ctx, teamID, expected, replacement)
	if err == nil && won {
		if perr := r.Repository.PutTeamExternalBot(context.Background(), teamID, store.TeamExternalBot{
			AppID: "cli_z", Name: "Z", RegisteredBy: "on_owner", RegisteredAt: 3,
		}); perr != nil {
			r.t.Fatalf("late register cli_z after CAS: %v", perr)
		}
	}
	return won, err
}

// TestSyncHallRebuildTopUpCoversBotInCASReadWriteWindow closes the residual
// read-to-write window inside the CAS: a bot appearing after the baseline
// snapshot but before the post-swap top-up still gets an old-hall obligation.
func TestSyncHallRebuildTopUpCoversBotInCASReadWriteWindow(t *testing.T) {
	f := newHallFixture(t, "oc_hall_old")
	ctx := context.Background()
	if err := f.repo.PutTeamExternalBot(ctx, "team1", store.TeamExternalBot{
		AppID: "cli_x", Name: "X", RegisteredBy: "on_owner", RegisteredAt: 1,
	}); err != nil {
		t.Fatal(err)
	}
	f.feishu.invalidAddChat = "oc_hall_old"
	f.feishu.chatStatusCodes = map[string]int{"oc_hall_old": 232002}
	f.service.repository = &registerAfterCASRepository{Repository: f.repo, t: t}

	if err := f.service.SyncHallMembers(ctx, "team1", []string{"cli_x"}, nil); err != nil {
		t.Fatalf("SyncHallMembers: %v", err)
	}
	team, err := f.repo.GetTeam(ctx, "team1")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"cli_x": false, "cli_z": false}
	for _, removal := range team.ExternalBotRemovals {
		if removal.ChatID == "oc_hall_old" {
			if _, ok := want[removal.AppID]; ok {
				want[removal.AppID] = true
			}
		}
	}
	for app, found := range want {
		if !found {
			t.Fatalf("post-win top-up must cover %s for oc_hall_old: %+v", app, team.ExternalBotRemovals)
		}
	}
}

// TestHallPrepareForcesHallScopeAfterSwap: a hall-add intent prepared with a
// stale hall id after a concurrent rebuild must stay Scope=hall, never be
// reclassified as arbitrary (which would make reconciliation re-add the active
// bot to the abandoned hall).
func TestHallPrepareForcesHallScopeAfterSwap(t *testing.T) {
	f := newHallFixture(t, "oc_hall_old")
	ctx := context.Background()
	if err := f.repo.PutTeamExternalBot(ctx, "team1", store.TeamExternalBot{
		AppID: "cli_z", Name: "Z", RegisteredBy: "on_owner", RegisteredAt: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if won, err := f.repo.CompareAndSetTeamHallChat(ctx, "team1", "oc_hall_old", "oc_hall_new"); err != nil || !won {
		t.Fatalf("replace hall: won=%v err=%v", won, err)
	}
	adds, err := f.repo.PrepareHallTeamExternalBotAdditions(ctx, "team1", "oc_hall_old", []string{"cli_z"})
	if err != nil || len(adds) != 1 {
		t.Fatalf("prepare hall addition: %+v err=%v", adds, err)
	}
	if adds[0].Scope != store.ExternalBotAdditionScopeHall {
		t.Fatalf("stale hall add must be forced to hall scope, got %q", adds[0].Scope)
	}

	if err := f.service.reconcileExternalBotRemovals(ctx, "team1", true); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if calls := f.feishu.find(http.MethodPost, "/chats/oc_hall_old/members"); len(calls) != 0 {
		t.Fatalf("misclassified hall intent re-added bot to abandoned hall: %+v", calls)
	}
	if calls := f.feishu.find(http.MethodDelete, "/chats/oc_hall_old/members"); len(calls) != 1 ||
		!strings.Contains(calls[0].Body, "cli_z") {
		t.Fatalf("stale hall intent should evict cli_z from old hall: %+v", calls)
	}
}
