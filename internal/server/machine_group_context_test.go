package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/botmux-ai/botmux-platform/internal/feishu"
	"github.com/botmux-ai/botmux-platform/internal/store"
)

// cancelAtPersistRepo cancels the request context exactly when the guarded
// group-chat persistence begins, then delegates to the real repository. It
// models the client disconnecting after Feishu created the group but before the
// chatID was recorded.
type cancelAtPersistRepo struct {
	store.Repository
	cancelReq context.CancelFunc
	t         *testing.T
}

func (r *cancelAtPersistRepo) AddTeamGroupChatWithBotGuard(ctx context.Context, teamID, chatID string, appIDs []string) error {
	r.cancelReq()
	// The persistence context must outlive the cancelled request context.
	if err := ctx.Err(); err != nil {
		r.t.Errorf("group persistence context was bound to the cancelled request: %v", err)
	}
	return r.Repository.AddTeamGroupChatWithBotGuard(ctx, teamID, chatID, appIDs)
}

// TestCreateGroupPersistsChatAfterRequestContextCancel: the create-group
// persistence used the request's cancellable context, so a client disconnect
// before the store write could lose the chatID and hide the group from later
// revocation enumeration. The write must run on a detached bounded context
// and still record the group.
func TestCreateGroupPersistsChatAfterRequestContextCancel(t *testing.T) {
	h := newGroupsHarness(t)
	fake := &fakeGroupFeishu{}
	server := httptest.NewServer(fake.handler())
	defer server.Close()
	h.apex.Feishu = feishu.NewClient(server.URL, "cli_platform", "sec", nil)
	h.seedAlice(agentBot("cli_a", "AgentA"))
	h.optIn("m-alice", "cli_a")

	reqCtx, cancel := context.WithCancel(context.Background())
	h.apex.Repository = &cancelAtPersistRepo{Repository: h.repository, cancelReq: cancel, t: t}

	body, _ := json.Marshal(map[string]any{"teamId": "t1", "appIds": []string{"cli_a"}, "name": "task"})
	req := httptest.NewRequest(http.MethodPost, "/v1/machine/groups", bytes.NewReader(body)).WithContext(reqCtx)
	req.Header.Set("Authorization", "Bearer "+h.aliceToken())
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	if !h.apex.handleMachineGroupsAPI(rec, req) {
		t.Fatal("groups handler did not claim the route")
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	team, err := h.repository.GetTeam(context.Background(), "t1")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, chatID := range team.GroupChatIDs {
		if chatID == "oc_new" {
			found = true
		}
	}
	if !found {
		t.Fatalf("created group chat was not persisted after request cancel: %+v", team.GroupChatIDs)
	}
}
