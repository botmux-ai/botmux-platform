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

// failConvertRepository makes every stale-addition conversion fail with a
// store outage while delegating everything else to the real repository.
type failConvertRepository struct {
	store.Repository
}

func (r *failConvertRepository) ConvertTeamExternalBotAdditionToRemoval(
	ctx context.Context, teamID string, addition store.TeamExternalBotAddition,
) error {
	return store.ErrUnavailable
}

// TestReconcileConversionFailureDoesNotStarveRemovals: one stale intent whose
// conversion fails must not abort the pass before phase 1. An unrelated
// already-durable removal for another revoked bot must still be evicted, and
// the returned error arms the retry backoff.
func TestReconcileConversionFailureDoesNotStarveRemovals(t *testing.T) {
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
	if _, err := f.repo.PrepareTeamExternalBotAdditions(ctx, "team1", "oc_hall_old", []string{"cli_stale"}); err != nil {
		t.Fatal(err)
	}
	if won, err := f.repo.CompareAndSetTeamHallChat(ctx, "team1", "oc_hall_old", "oc_hall_new"); err != nil || !won {
		t.Fatalf("replace hall: won=%v err=%v", won, err)
	}
	// A separate revoked bot has durable removals for the new hall and group.
	if err := f.repo.PutTeamExternalBot(ctx, "team1", store.TeamExternalBot{
		AppID: "cli_gone", Name: "Gone", RegisteredBy: "on_owner", RegisteredAt: 2,
	}); err != nil {
		t.Fatal(err)
	}
	if removed, err := f.repo.RemoveTeamExternalBot(ctx, "team1", "cli_gone", "on_owner", "on_owner"); err != nil || !removed {
		t.Fatalf("remove cli_gone: removed=%v err=%v", removed, err)
	}

	f.service.repository = &failConvertRepository{Repository: f.repo}
	err := f.service.reconcileExternalBotRemovals(ctx, "team1", true)
	if err == nil {
		t.Fatal("a failed conversion must surface as an error/backoff")
	}
	if calls := f.feishu.find(http.MethodDelete, "/chats/oc_task/members"); len(calls) != 1 ||
		!strings.Contains(calls[0].Body, "cli_gone") {
		t.Fatalf("unrelated durable removal starved by conversion failure: %+v", calls)
	}
}

// failPhase3GetTeamRepository fails GetTeam only after the phase-2 guarded
// settlement has run (and thereby enqueued a fresh removal).
type failPhase3GetTeamRepository struct {
	store.Repository
	failNextGet bool
}

func (r *failPhase3GetTeamRepository) GetTeam(ctx context.Context, teamID string) (store.TeamDoc, error) {
	if r.failNextGet {
		return store.TeamDoc{}, store.ErrUnavailable
	}
	return r.Repository.GetTeam(ctx, teamID)
}

func (r *failPhase3GetTeamRepository) ResolveHallExternalBotAdditionIfCurrent(
	ctx context.Context, teamID string, addition store.TeamExternalBotAddition,
) (bool, error) {
	matched, err := r.Repository.ResolveHallExternalBotAdditionIfCurrent(ctx, teamID, addition)
	r.failNextGet = true
	return matched, err
}

// TestReconcilePhase3ReadFailureIsNotFalseSuccess: if the final phase-3 read
// fails after phase 2 enqueued a removal, the pass must report the error
// instead of returning nil while the removal stays undrained.
func TestReconcilePhase3ReadFailureIsNotFalseSuccess(t *testing.T) {
	f := newHallFixture(t, "oc_hall")
	ctx := context.Background()
	if err := f.repo.PutTeamExternalBot(ctx, "team1", store.TeamExternalBot{
		AppID: "cli_x", Name: "X", RegisteredBy: "on_owner", RegisteredAt: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.repo.PrepareTeamExternalBotAdditions(ctx, "team1", "oc_hall", []string{"cli_x"}); err != nil {
		t.Fatal(err)
	}
	// Revoke the bot and clear the ordinary revocation rows so the only new
	// removal is the one phase 2 enqueues from the inactive addition.
	if removed, err := f.repo.RemoveTeamExternalBot(ctx, "team1", "cli_x", "on_owner", "on_owner"); err != nil || !removed {
		t.Fatalf("remove cli_x: removed=%v err=%v", removed, err)
	}
	team, _ := f.repo.GetTeam(ctx, "team1")
	for _, removal := range team.ExternalBotRemovals {
		if err := f.repo.CompleteTeamExternalBotRemoval(ctx, "team1", removal.ID, removal.AppID, removal.ChatID); err != nil {
			t.Fatal(err)
		}
	}

	f.service.repository = &failPhase3GetTeamRepository{Repository: f.repo}
	err := f.service.reconcileExternalBotRemovals(ctx, "team1", true)
	if err == nil {
		t.Fatal("phase-3 GetTeam failure must be reported, not swallowed as success")
	}
	team, gerr := f.repo.GetTeam(ctx, "team1")
	if gerr != nil {
		t.Fatal(gerr)
	}
	if len(team.ExternalBotRemovals) == 0 {
		t.Fatalf("the phase-2-enqueued removal should remain durable after a failed phase-3 read: %+v", team.ExternalBotRemovals)
	}
}

// slowConvertRepository blocks every stale-addition conversion until the test
// releases it, modelling a slow store conversion rather than an immediate
// error.
type slowConvertRepository struct {
	store.Repository
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (r *slowConvertRepository) ConvertTeamExternalBotAdditionToRemoval(
	ctx context.Context, teamID string, addition store.TeamExternalBotAddition,
) error {
	r.once.Do(func() { close(r.entered) })
	<-r.release
	return r.Repository.ConvertTeamExternalBotAdditionToRemoval(ctx, teamID, addition)
}

// TestReconcileDrainsExistingRemovalsBeforeSlowConversion: already-durable
// removals must be evicted before phase 0 runs a potentially slow conversion.
// When the conversion seam is entered, the existing group/hall DELETEs must
// already have been issued; old ordering ran conversion first and starved them.
func TestReconcileDrainsExistingRemovalsBeforeSlowConversion(t *testing.T) {
	f := newHallFixture(t, "oc_hall")
	ctx := context.Background()
	if err := f.repo.AddTeamGroupChat(ctx, "team1", "oc_task"); err != nil {
		t.Fatal(err)
	}
	// A revoked bot already has durable removals for the hall and group.
	if err := f.repo.PutTeamExternalBot(ctx, "team1", store.TeamExternalBot{
		AppID: "cli_gone", Name: "Gone", RegisteredBy: "on_owner", RegisteredAt: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if removed, err := f.repo.RemoveTeamExternalBot(ctx, "team1", "cli_gone", "on_owner", "on_owner"); err != nil || !removed {
		t.Fatalf("remove cli_gone: removed=%v err=%v", removed, err)
	}
	// A stale hall addition whose conversion will block.
	if err := f.repo.PutTeamExternalBot(ctx, "team1", store.TeamExternalBot{
		AppID: "cli_slow", Name: "Slow", RegisteredBy: "on_owner", RegisteredAt: 2,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.repo.PrepareTeamExternalBotAdditions(ctx, "team1", "oc_hall", []string{"cli_slow"}); err != nil {
		t.Fatal(err)
	}
	if won, err := f.repo.CompareAndSetTeamHallChat(ctx, "team1", "oc_hall", "oc_hall_new"); err != nil || !won {
		t.Fatalf("replace hall: won=%v err=%v", won, err)
	}

	wrapper := &slowConvertRepository{
		Repository: f.repo, entered: make(chan struct{}), release: make(chan struct{}),
	}
	f.service.repository = wrapper
	done := make(chan error, 1)
	go func() { done <- f.service.reconcileExternalBotRemovals(ctx, "team1", true) }()

	select {
	case <-wrapper.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("slow conversion was never reached")
	}
	// Conversion has started only AFTER the removal phase. The existing
	// durable removals must already have been evicted.
	if calls := f.feishu.find(http.MethodDelete, "/chats/oc_task/members"); len(calls) != 1 ||
		!strings.Contains(calls[0].Body, "cli_gone") {
		t.Fatalf("existing group removal starved by slow conversion: %+v", calls)
	}
	if calls := f.feishu.find(http.MethodDelete, "/chats/oc_hall/members"); len(calls) == 0 {
		t.Fatalf("existing hall removal was not drained before conversion: %+v", calls)
	}

	close(wrapper.release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("reconcile after release: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("reconcile did not finish after releasing conversion")
	}
}
