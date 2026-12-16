package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/botmux-ai/botmux-platform/internal/auth"
	"github.com/botmux-ai/botmux-platform/internal/feishu"
	"github.com/botmux-ai/botmux-platform/internal/store"
	"github.com/botmux-ai/botmux-platform/internal/teamsync"
)

type revocationFeishuCall struct {
	method string
	path   string
	body   string
}

type revocationFeishu struct {
	server *httptest.Server
	mu     sync.Mutex
	calls  []revocationFeishuCall
}

func newRevocationFeishu(t *testing.T) *revocationFeishu {
	t.Helper()
	f := &revocationFeishu{}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.calls = append(f.calls, revocationFeishuCall{method: r.Method, path: r.URL.Path, body: string(body)})
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/open-apis/auth/v3/tenant_access_token/internal" {
			_, _ = io.WriteString(w, `{"code":0,"tenant_access_token":"test-token","expire":7200}`)
			return
		}
		_, _ = io.WriteString(w, `{"code":0,"data":{"invalid_id_list":[]}}`)
	}))
	t.Cleanup(f.server.Close)
	return f
}

func (f *revocationFeishu) client() *feishu.Client {
	return feishu.NewClient(f.server.URL, "cli_platform00000000", "secret", nil)
}

func (f *revocationFeishu) removals(chatID string) []revocationFeishuCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []revocationFeishuCall
	for _, call := range f.calls {
		if call.method == http.MethodDelete && call.path == "/open-apis/im/v1/chats/"+chatID+"/members" {
			out = append(out, call)
		}
	}
	return out
}

func newRevocationHarness(t *testing.T) (*externalBotHarness, *revocationFeishu) {
	t.Helper()
	h := newExternalBotHarness(t)
	fake := newRevocationFeishu(t)
	h.apex.Feishu = fake.client()
	h.apex.TeamSync = teamsync.NewService(h.repo, h.apex.Registry, fake.client())
	if won, err := h.repo.CompareAndSetTeamHallChat(context.Background(), extTeam, "", "oc_hall"); err != nil || !won {
		t.Fatalf("seed hall: won=%v err=%v", won, err)
	}
	if err := h.repo.AddTeamGroupChat(context.Background(), extTeam, "oc_task"); err != nil {
		t.Fatal(err)
	}
	return h, fake
}

func waitForExternalRevocation(t *testing.T, h *externalBotHarness, fake *revocationFeishu) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		team, err := h.repo.GetTeam(context.Background(), extTeam)
		if err != nil {
			t.Fatal(err)
		}
		if len(team.ExternalBotRemovals) == 0 && len(fake.removals("oc_hall")) > 0 && len(fake.removals("oc_task")) > 0 {
			for _, chatID := range []string{"oc_hall", "oc_task"} {
				for _, call := range fake.removals(chatID) {
					if !strings.Contains(call.body, extAppID) {
						t.Fatalf("%s removal has wrong body: %+v", chatID, call)
					}
				}
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	team, _ := h.repo.GetTeam(context.Background(), extTeam)
	t.Fatalf("revocation did not drain: pending=%+v hall=%+v task=%+v", team.ExternalBotRemovals, fake.removals("oc_hall"), fake.removals("oc_task"))
}

func TestLeaveTeamEvictsExternalBotFromHallAndOrdinaryGroups(t *testing.T) {
	h, fake := newRevocationHarness(t)
	if err := h.repo.PutTeamExternalBot(context.Background(), extTeam, store.TeamExternalBot{
		AppID: extAppID, Name: "Outside", RegisteredBy: "u-bob", RegisteredAt: 1,
	}); err != nil {
		t.Fatal(err)
	}
	status, body := h.call(http.MethodPost, "/api/teams/"+extTeam+"/leave", "u-bob", nil)
	expectExternalBotStatus(t, status, body, http.StatusOK, "")
	waitForExternalRevocation(t, h, fake)
}

func TestDeleteExternalBotEvictsItFromHallAndOrdinaryGroups(t *testing.T) {
	h, fake := newRevocationHarness(t)
	if err := h.repo.PutTeamExternalBot(context.Background(), extTeam, store.TeamExternalBot{
		AppID: extAppID, Name: "Outside", RegisteredBy: "u-bob", RegisteredAt: 1,
	}); err != nil {
		t.Fatal(err)
	}
	status, body := h.remove("u-bob", extAppID)
	expectExternalBotStatus(t, status, body, http.StatusOK, "")
	waitForExternalRevocation(t, h, fake)
}

func TestRejoinOrphanCleanupEvictsOldVouchFromEveryTeamChat(t *testing.T) {
	h, fake := newRevocationHarness(t)
	seedOrphanExternalBot(t, h.repo, extTeam, store.TeamExternalBot{
		AppID: extAppID, Name: "Old vouch", RegisteredBy: "u-dave", RegisteredAt: 1,
	})
	invite, err := auth.IssueTeamInvite(h.cfg, auth.TeamInvitePayload{TeamID: extTeam, TeamName: "Team", InviterUnionID: "u-alice"})
	if err != nil {
		t.Fatal(err)
	}
	status, body := h.call(http.MethodPost, "/api/teams/accept", "u-dave", map[string]any{"invite": invite})
	expectExternalBotStatus(t, status, body, http.StatusOK, "")
	waitForExternalRevocation(t, h, fake)
}
