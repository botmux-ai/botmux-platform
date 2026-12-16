package server

import (
	"context"
	"net/http"
	"sync"
	"testing"

	"github.com/botmux-ai/botmux-platform/internal/auth"
	"github.com/botmux-ai/botmux-platform/internal/store"
)

type blockingFirstInviteCleanupRepository struct {
	store.Repository
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (r *blockingFirstInviteCleanupRepository) RemoveTeamExternalBotsByWhileNonMember(ctx context.Context, teamID, registeredBy string) error {
	first := false
	r.once.Do(func() {
		first = true
		close(r.started)
	})
	if first {
		<-r.release
	}
	return r.Repository.RemoveTeamExternalBotsByWhileNonMember(ctx, teamID, registeredBy)
}

func TestDuplicateInviteAcceptDoesNotDeleteRejoinedEpoch(t *testing.T) {
	h := newExternalBotHarness(t)
	seedOrphanExternalBot(t, h.repo, extTeam, store.TeamExternalBot{
		AppID: extAppID, Name: "Old vouch", RegisteredBy: "u-dave", RegisteredAt: 1,
	})
	wrapper := &blockingFirstInviteCleanupRepository{Repository: h.repo, started: make(chan struct{}), release: make(chan struct{})}
	h.apex.Repository = wrapper
	invite, err := auth.IssueTeamInvite(h.cfg, auth.TeamInvitePayload{TeamID: extTeam, TeamName: "Team", InviterUnionID: "u-alice"})
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		status int
		body   map[string]any
	}
	first := make(chan result, 1)
	go func() {
		status, body := h.call(http.MethodPost, "/api/teams/accept", "u-dave", map[string]any{"invite": invite})
		first <- result{status: status, body: body}
	}()
	<-wrapper.started
	// A second acceptance completes the rejoin and the member registers a new
	// vouch before the first request's delayed cleanup is released.
	status, body := h.call(http.MethodPost, "/api/teams/accept", "u-dave", map[string]any{"invite": invite})
	expectExternalBotStatus(t, status, body, http.StatusOK, "")
	status, body = h.register("u-dave", map[string]any{"appId": extAppID, "name": "New epoch"})
	expectExternalBotStatus(t, status, body, http.StatusOK, "")
	close(wrapper.release)
	if got := <-first; got.status != http.StatusOK {
		t.Fatalf("first accept = %d %v", got.status, got.body)
	}
	team, err := h.repo.GetTeam(context.Background(), extTeam)
	if err != nil || len(team.ExternalBots) != 1 || team.ExternalBots[0].Name != "New epoch" {
		t.Fatalf("duplicate accept deleted the new membership epoch: %+v err=%v", team.ExternalBots, err)
	}
}
