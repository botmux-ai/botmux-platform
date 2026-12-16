package teamsync

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/botmux-ai/botmux-platform/internal/feishu"
	"github.com/botmux-ai/botmux-platform/internal/store"
	"github.com/botmux-ai/botmux-platform/internal/tunnel"
)

func TestExternalBotRemovalRetriesEveryTeamChatAfterRestart(t *testing.T) {
	f := newHallFixture(t, "oc_hall")
	ctx := context.Background()
	for _, chatID := range []string{"oc_task", "oc_other"} {
		if err := f.repo.AddTeamGroupChat(ctx, "team1", chatID); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.repo.PutTeamExternalBot(ctx, "team1", store.TeamExternalBot{AppID: "cli_ext", Name: "Outside", RegisteredBy: "on_owner", RegisteredAt: 1}); err != nil {
		t.Fatal(err)
	}
	removed, err := f.repo.RemoveTeamExternalBot(ctx, "team1", "cli_ext", "on_owner", "on_owner")
	if err != nil || !removed {
		t.Fatalf("remove = %v err=%v", removed, err)
	}
	t0 := time.UnixMilli(1_700_000_000_000)
	f.service.now = func() time.Time { return t0 }
	f.feishu.removeErr = true
	if err := f.service.reconcileExternalBotRemovals(ctx, "team1", true); err == nil {
		t.Fatal("first eviction failure was swallowed")
	}
	team, err := f.repo.GetTeam(ctx, "team1")
	if err != nil || len(team.ExternalBotRemovals) != 3 {
		t.Fatalf("durable removals after failure = %+v err=%v", team.ExternalBotRemovals, err)
	}
	before := len(f.feishu.find(http.MethodDelete, "/members"))
	f.service.now = func() time.Time { return t0.Add(time.Minute) }
	if err := f.service.reconcileExternalBotRemovals(ctx, "team1", false); err != nil {
		t.Fatal(err)
	}
	if got := len(f.feishu.find(http.MethodDelete, "/members")); got != before {
		t.Fatalf("retry ran inside backoff: calls %d -> %d", before, got)
	}

	// A fresh service has no in-memory failure timestamp. The persisted queue
	// is enough to finish all three chats immediately after a restart.
	f.feishu.removeErr = false
	restarted := NewService(f.repo, f.registry, f.feishu.client())
	restarted.now = func() time.Time { return t0.Add(11 * time.Minute) }
	if err := restarted.reconcileExternalBotRemovals(ctx, "team1", false); err != nil {
		t.Fatal(err)
	}
	team, err = f.repo.GetTeam(ctx, "team1")
	if err != nil || len(team.ExternalBotRemovals) != 0 {
		t.Fatalf("removals after restart = %+v err=%v", team.ExternalBotRemovals, err)
	}
	for _, chatID := range []string{"oc_hall", "oc_task", "oc_other"} {
		calls := f.feishu.find(http.MethodDelete, "/open-apis/im/v1/chats/"+chatID+"/members")
		if len(calls) != 2 || !strings.Contains(calls[1].Body, "cli_ext") {
			t.Fatalf("%s eviction calls = %+v, want failure then success", chatID, calls)
		}
	}
}

func TestExternalBotRemovalRejoinKeepsHallButEvictsOrdinaryGroup(t *testing.T) {
	f := newHallFixture(t, "oc_hall")
	ctx := context.Background()
	if err := f.repo.AddTeamGroupChat(ctx, "team1", "oc_task"); err != nil {
		t.Fatal(err)
	}
	bot := store.TeamExternalBot{AppID: "cli_ext", Name: "Outside", RegisteredBy: "on_owner", RegisteredAt: 1}
	if err := f.repo.PutTeamExternalBot(ctx, "team1", bot); err != nil {
		t.Fatal(err)
	}
	if removed, err := f.repo.RemoveTeamExternalBot(ctx, "team1", "cli_ext", "on_owner", "on_owner"); err != nil || !removed {
		t.Fatalf("remove = %v err=%v", removed, err)
	}
	bot.Name = "Re-registered"
	bot.RegisteredAt = 2
	if err := f.repo.PutTeamExternalBot(ctx, "team1", bot); err != nil {
		t.Fatal(err)
	}
	if err := f.service.reconcileExternalBotRemovals(ctx, "team1", true); err != nil {
		t.Fatal(err)
	}
	if calls := f.feishu.find(http.MethodDelete, "/open-apis/im/v1/chats/oc_hall/members"); len(calls) != 0 {
		t.Fatalf("active hall bot was evicted: %+v", calls)
	}
	if calls := f.feishu.find(http.MethodDelete, "/open-apis/im/v1/chats/oc_task/members"); len(calls) != 1 || !strings.Contains(calls[0].Body, "cli_ext") {
		t.Fatalf("old-epoch ordinary-group membership was not evicted: %+v", calls)
	}
	if calls := f.feishu.find(http.MethodPost, "/open-apis/im/v1/chats/oc_hall/members"); len(calls) < 1 || !strings.Contains(calls[0].Body, "cli_ext") {
		t.Fatalf("active hall membership was not repaired: %+v", calls)
	}
	team, err := f.repo.GetTeam(ctx, "team1")
	if err != nil || len(team.ExternalBotRemovals) != 0 {
		t.Fatalf("stale removals were not acknowledged: %+v err=%v", team.ExternalBotRemovals, err)
	}
}

func TestSyncHallMembersRestoresRegistrationThatRacedRemoval(t *testing.T) {
	ctx := context.Background()
	repo := store.NewDocumentRepository(store.NewMemoryDatabaseProvider())
	if err := repo.CreateTeam(ctx, store.TeamDoc{
		ID: "team1", Name: "Team", Members: []string{"on_owner"}, CreatedBy: "on_owner",
		HallChatID: "oc_hall", CreatedAt: time.Now().UnixMilli(),
	}); err != nil {
		t.Fatal(err)
	}
	tokenRequested := make(chan struct{})
	releaseToken := make(chan struct{})
	var tokenOnce sync.Once
	var mu sync.Mutex
	var removalBodies, addBodies []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/open-apis/auth/v3/tenant_access_token/internal":
			tokenOnce.Do(func() { close(tokenRequested) })
			<-releaseToken
			_, _ = io.WriteString(w, `{"code":0,"tenant_access_token":"test-token","expire":7200}`)
		case r.Method == http.MethodDelete && r.URL.Path == "/open-apis/im/v1/chats/oc_hall/members":
			mu.Lock()
			removalBodies = append(removalBodies, string(body))
			mu.Unlock()
			_, _ = io.WriteString(w, `{"code":0,"data":{}}`)
		case r.Method == http.MethodPost && r.URL.Path == "/open-apis/im/v1/chats/oc_hall/members":
			mu.Lock()
			addBodies = append(addBodies, string(body))
			mu.Unlock()
			_, _ = io.WriteString(w, `{"code":0,"data":{"invalid_id_list":[]}}`)
		default:
			_, _ = io.WriteString(w, `{"code":0,"data":{}}`)
		}
	}))
	defer server.Close()
	registry := tunnel.NewRegistry(time.Minute, "", nil)
	service := NewService(repo, registry, feishu.NewClient(server.URL, "cli_platform", "secret", nil))
	done := make(chan error, 1)
	go func() { done <- service.SyncHallMembers(ctx, "team1", nil, []string{"cli_ext"}) }()
	select {
	case <-tokenRequested:
	case <-time.After(2 * time.Second):
		t.Fatal("hall sync did not request a token")
	}
	if err := repo.PutTeamExternalBot(ctx, "team1", store.TeamExternalBot{
		AppID: "cli_ext", Name: "New registration", RegisteredBy: "on_owner", RegisteredAt: 2,
	}); err != nil {
		t.Fatal(err)
	}
	close(releaseToken)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(removalBodies) != 1 || !strings.Contains(removalBodies[0], "cli_ext") {
		t.Fatalf("removal = %+v, want the stale delete", removalBodies)
	}
	if len(addBodies) != 1 || !strings.Contains(addBodies[0], "cli_ext") {
		t.Fatalf("post-delete re-add = %+v, want the new active registration restored", addBodies)
	}
}
