package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/botmux-ai/botmux-platform/internal/feishu"
	"github.com/botmux-ai/botmux-platform/internal/store"
	"github.com/botmux-ai/botmux-platform/internal/teamsync"
	"github.com/botmux-ai/botmux-platform/internal/tunnel"
)

// revokeBeforeGroupGuardRepository places the revocation exactly between the
// Feishu write and the repository's post-write guard.
type revokeBeforeGroupGuardRepository struct {
	store.Repository
	appID        string
	registeredBy string
	failResolve  bool
}

func (r *revokeBeforeGroupGuardRepository) revoke() {
	ctx := context.Background()
	_, _ = r.Repository.RemoveTeamExternalBot(ctx, "t1", r.appID, r.registeredBy, r.registeredBy)
	// The ordinary revocation queue has already drained before the late
	// Feishu add arrives; only the post-write guard can catch it now.
	team, _ := r.Repository.GetTeam(ctx, "t1")
	for _, removal := range team.ExternalBotRemovals {
		_ = r.Repository.CompleteTeamExternalBotRemoval(ctx, "t1", removal.ID, removal.AppID, removal.ChatID)
	}
}

func (r *revokeBeforeGroupGuardRepository) AddTeamGroupChatWithBotGuard(ctx context.Context, teamID, chatID string, appIDs []string) error {
	r.revoke()
	return r.Repository.AddTeamGroupChatWithBotGuard(ctx, teamID, chatID, appIDs)
}

func (r *revokeBeforeGroupGuardRepository) ResolveTeamExternalBotAdditions(ctx context.Context, teamID, chatID string, additions []store.TeamExternalBotAddition) error {
	r.revoke()
	if r.failResolve {
		r.failResolve = false
		return store.ErrUnavailable
	}
	return r.Repository.ResolveTeamExternalBotAdditions(ctx, teamID, chatID, additions)
}

func newLateGroupRevocationHarness(t *testing.T) (*machineAPIHarness, func()) {
	t.Helper()
	h := newGroupsHarness(t)
	fake := &fakeGroupFeishu{}
	server := httptest.NewServer(fake.handler())
	h.apex.Feishu = feishu.NewClient(server.URL, "cli_platform", "sec", nil)
	if err := h.repository.AddTeamMember(context.Background(), "t1", "u-bob"); err != nil {
		t.Fatal(err)
	}
	h.seedAlice()
	if err := h.repository.PutTeamExternalBot(context.Background(), "t1", store.TeamExternalBot{
		AppID: "cli_ext", Name: "Outside", RegisteredBy: "u-bob", RegisteredAt: 1,
	}); err != nil {
		t.Fatal(err)
	}
	h.apex.Repository = &revokeBeforeGroupGuardRepository{Repository: h.repository, appID: "cli_ext", registeredBy: "u-bob"}
	return h, server.Close
}

func expectLateGroupRevocation(t *testing.T, h *machineAPIHarness, chatID string) {
	t.Helper()
	team, err := h.repository.GetTeam(context.Background(), "t1")
	if err != nil {
		t.Fatal(err)
	}
	if len(team.ExternalBotRemovals) != 1 || team.ExternalBotRemovals[0].AppID != "cli_ext" || team.ExternalBotRemovals[0].ChatID != chatID {
		t.Fatalf("late Feishu addition was not re-queued for %s: %+v", chatID, team.ExternalBotRemovals)
	}
}

func TestMachineGroupCreateGuardsBotRevokedAfterFeishuCreate(t *testing.T) {
	h, closeServer := newLateGroupRevocationHarness(t)
	defer closeServer()
	r := h.call(http.MethodPost, "/v1/machine/groups", h.aliceToken(), groupBody("cli_ext"))
	if r.status != http.StatusOK {
		t.Fatalf("%d %s", r.status, r.text)
	}
	expectLateGroupRevocation(t, h, "oc_new")
}

func TestMachineGroupMembersGuardsBotRevokedAfterFeishuAdd(t *testing.T) {
	h, closeServer := newLateGroupRevocationHarness(t)
	defer closeServer()
	if err := h.repository.AddTeamGroupChat(context.Background(), "t1", "oc_task"); err != nil {
		t.Fatal(err)
	}
	r := h.call(http.MethodPost, "/v1/machine/groups/oc_task/members", h.aliceToken(), groupBody("cli_ext"))
	if r.status != http.StatusOK {
		t.Fatalf("%d %s", r.status, r.text)
	}
	expectLateGroupRevocation(t, h, "oc_task")
}

func TestMachineGroupMembersResolveFailureKeepsDurableIntent(t *testing.T) {
	h, closeServer := newLateGroupRevocationHarness(t)
	defer closeServer()
	if err := h.repository.AddTeamGroupChat(context.Background(), "t1", "oc_task"); err != nil {
		t.Fatal(err)
	}
	h.apex.Repository.(*revokeBeforeGroupGuardRepository).failResolve = true
	r := h.call(http.MethodPost, "/v1/machine/groups/oc_task/members", h.aliceToken(), groupBody("cli_ext"))
	if r.status != http.StatusServiceUnavailable {
		t.Fatalf("%d %s", r.status, r.text)
	}
	team, err := h.repository.GetTeam(context.Background(), "t1")
	if err != nil || len(team.ExternalBotAdditions) != 1 || len(team.ExternalBotRemovals) != 0 {
		t.Fatalf("failed resolve lost its durable intent: additions=%+v removals=%+v err=%v", team.ExternalBotAdditions, team.ExternalBotRemovals, err)
	}
	service := teamsync.NewService(h.apex.Repository, tunnel.NewRegistry(time.Minute, "", nil), h.apex.Feishu)
	if err := service.PushToMembers(context.Background(), "t1"); err != nil {
		t.Fatal(err)
	}
	team, err = h.repository.GetTeam(context.Background(), "t1")
	if err != nil || len(team.ExternalBotAdditions) != 0 || len(team.ExternalBotRemovals) != 0 {
		t.Fatalf("durable intent did not settle after recovery: additions=%+v removals=%+v err=%v", team.ExternalBotAdditions, team.ExternalBotRemovals, err)
	}
}
