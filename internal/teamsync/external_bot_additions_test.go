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
)

func TestExternalBotAdditionIntentCompletesActiveAddAfterRestart(t *testing.T) {
	f := newHallFixture(t, "oc_hall")
	ctx := context.Background()
	if err := f.repo.PutTeamExternalBot(ctx, "team1", store.TeamExternalBot{AppID: "cli_ext", Name: "Outside", RegisteredBy: "on_owner", RegisteredAt: 1}); err != nil {
		t.Fatal(err)
	}
	additions, err := f.repo.PrepareTeamExternalBotAdditions(ctx, "team1", "oc_hall", []string{"cli_ext"})
	if err != nil || len(additions) != 1 {
		t.Fatalf("prepare additions = %+v err=%v", additions, err)
	}
	// Simulate a crash before the Feishu call. A fresh service completes the
	// still-active add rather than merely discarding the intent.
	restarted := NewService(f.repo, f.registry, f.feishu.client())
	if err := restarted.reconcileExternalBotRemovals(ctx, "team1", true); err != nil {
		t.Fatal(err)
	}
	if calls := f.feishu.find(http.MethodPost, "/open-apis/im/v1/chats/oc_hall/members"); len(calls) < 1 || !strings.Contains(calls[0].Body, "cli_ext") {
		t.Fatalf("active addition was not completed after restart: %+v", calls)
	}
	team, err := f.repo.GetTeam(ctx, "team1")
	if err != nil || len(team.ExternalBotAdditions) != 0 || len(team.ExternalBotRemovals) != 0 {
		t.Fatalf("active intent did not settle: additions=%+v removals=%+v err=%v", team.ExternalBotAdditions, team.ExternalBotRemovals, err)
	}
}

func TestExternalBotAdditionIntentEvictsRevokedAddAfterRestart(t *testing.T) {
	f := newHallFixture(t, "oc_hall")
	ctx := context.Background()
	if err := f.repo.PutTeamExternalBot(ctx, "team1", store.TeamExternalBot{AppID: "cli_ext", Name: "Outside", RegisteredBy: "on_owner", RegisteredAt: 1}); err != nil {
		t.Fatal(err)
	}
	additions, err := f.repo.PrepareTeamExternalBotAdditions(ctx, "team1", "oc_hall", []string{"cli_ext"})
	if err != nil || len(additions) != 1 {
		t.Fatalf("prepare additions = %+v err=%v", additions, err)
	}
	if removed, err := f.repo.RemoveTeamExternalBot(ctx, "team1", "cli_ext", "on_owner", "on_owner"); err != nil || !removed {
		t.Fatalf("remove = %v err=%v", removed, err)
	}
	team, _ := f.repo.GetTeam(ctx, "team1")
	for _, removal := range team.ExternalBotRemovals {
		if err := f.repo.CompleteTeamExternalBotRemoval(ctx, "team1", removal.ID, removal.AppID, removal.ChatID); err != nil {
			t.Fatal(err)
		}
	}
	restarted := NewService(f.repo, f.registry, f.feishu.client())
	if err := restarted.reconcileExternalBotRemovals(ctx, "team1", true); err != nil {
		t.Fatal(err)
	}
	if calls := f.feishu.find(http.MethodDelete, "/open-apis/im/v1/chats/oc_hall/members"); len(calls) != 1 || !strings.Contains(calls[0].Body, "cli_ext") {
		t.Fatalf("revoked addition was not evicted after restart: %+v", calls)
	}
	team, err = f.repo.GetTeam(ctx, "team1")
	if err != nil || len(team.ExternalBotAdditions) != 0 || len(team.ExternalBotRemovals) != 0 {
		t.Fatalf("revoked intent did not settle: additions=%+v removals=%+v err=%v", team.ExternalBotAdditions, team.ExternalBotRemovals, err)
	}
}

type blockingHallCASRepository struct {
	store.Repository
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (r *blockingHallCASRepository) CompareAndSetTeamHallChat(ctx context.Context, teamID, expected, replacement string) (bool, error) {
	r.once.Do(func() { close(r.started) })
	<-r.release
	return r.Repository.CompareAndSetTeamHallChat(ctx, teamID, expected, replacement)
}

func TestHallCreationDoesNotAddBotRevokedBeforeCommit(t *testing.T) {
	f := newHallFixture(t, "")
	ctx := context.Background()
	if err := f.repo.PutTeamExternalBot(ctx, "team1", store.TeamExternalBot{AppID: "cli_ext", Name: "Outside", RegisteredBy: "on_owner", RegisteredAt: 1}); err != nil {
		t.Fatal(err)
	}
	wrapper := &blockingHallCASRepository{Repository: f.repo, started: make(chan struct{}), release: make(chan struct{})}
	f.service.repository = wrapper
	done := make(chan error, 1)
	go func() { done <- f.service.SyncHallMembers(ctx, "team1", nil, nil) }()
	select {
	case <-wrapper.started:
	case <-time.After(2 * time.Second):
		t.Fatal("hall creation did not reach its CAS")
	}
	if removed, err := f.repo.RemoveTeamExternalBot(ctx, "team1", "cli_ext", "on_owner", "on_owner"); err != nil || !removed {
		t.Fatalf("remove = %v err=%v", removed, err)
	}
	team, _ := f.repo.GetTeam(ctx, "team1")
	for _, removal := range team.ExternalBotRemovals {
		_ = f.repo.CompleteTeamExternalBotRemoval(ctx, "team1", removal.ID, removal.AppID, removal.ChatID)
	}
	close(wrapper.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var added strings.Builder
	for _, call := range f.feishu.find(http.MethodPost, "/open-apis/im/v1/chats/oc_built/members") {
		added.WriteString(call.Body)
	}
	if strings.Contains(added.String(), "cli_ext") {
		t.Fatalf("revoked bot was added during hall creation: %s", added.String())
	}
	team, err := f.repo.GetTeam(ctx, "team1")
	if err != nil || len(team.ExternalBotAdditions) != 0 {
		t.Fatalf("revoked hall creation left an addition intent: %+v err=%v", team.ExternalBotAdditions, err)
	}
}

func TestHallAddInFlightIsEvictedAfterLateResolve(t *testing.T) {
	f := newHallFixture(t, "oc_hall")
	ctx := context.Background()
	if err := f.repo.PutTeamExternalBot(ctx, "team1", store.TeamExternalBot{AppID: "cli_ext", Name: "Outside", RegisteredBy: "on_owner", RegisteredAt: 1}); err != nil {
		t.Fatal(err)
	}
	addStarted := make(chan struct{})
	releaseAdd := make(chan struct{})
	var addOnce sync.Once
	var mu sync.Mutex
	var removalBodies []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/open-apis/auth/v3/tenant_access_token/internal" {
			_, _ = io.WriteString(w, `{"code":0,"tenant_access_token":"test-token","expire":7200}`)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/open-apis/im/v1/chats/oc_hall/members" {
			addOnce.Do(func() { close(addStarted) })
			<-releaseAdd
		}
		if r.Method == http.MethodDelete && r.URL.Path == "/open-apis/im/v1/chats/oc_hall/members" {
			mu.Lock()
			removalBodies = append(removalBodies, string(body))
			mu.Unlock()
		}
		_, _ = io.WriteString(w, `{"code":0,"data":{"invalid_id_list":[]}}`)
	}))
	defer server.Close()
	f.service.feishu = feishu.NewClient(server.URL, "cli_platform", "secret", nil)
	done := make(chan error, 1)
	go func() { done <- f.service.SyncHallMembers(ctx, "team1", []string{"cli_ext"}, nil) }()
	select {
	case <-addStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("hall add did not reach Feishu")
	}
	if removed, err := f.repo.RemoveTeamExternalBot(ctx, "team1", "cli_ext", "on_owner", "on_owner"); err != nil || !removed {
		t.Fatalf("remove = %v err=%v", removed, err)
	}
	team, _ := f.repo.GetTeam(ctx, "team1")
	for _, removal := range team.ExternalBotRemovals {
		_ = f.repo.CompleteTeamExternalBotRemoval(ctx, "team1", removal.ID, removal.AppID, removal.ChatID)
	}
	close(releaseAdd)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if len(removalBodies) != 1 || !strings.Contains(removalBodies[0], "cli_ext") {
		mu.Unlock()
		t.Fatalf("late hall add was not evicted after resolve: %+v", removalBodies)
	}
	mu.Unlock()
	team, err := f.repo.GetTeam(ctx, "team1")
	if err != nil || len(team.ExternalBotAdditions) != 0 || len(team.ExternalBotRemovals) != 0 {
		t.Fatalf("late hall add left durable state: additions=%+v removals=%+v err=%v", team.ExternalBotAdditions, team.ExternalBotRemovals, err)
	}
}
