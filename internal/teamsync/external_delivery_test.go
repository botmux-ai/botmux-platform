package teamsync

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/botmux-ai/botmux-platform/internal/feishu"
	"github.com/botmux-ai/botmux-platform/internal/store"
	"github.com/botmux-ai/botmux-platform/internal/tunnel"
	"github.com/gorilla/websocket"
)

func newCapabilityRegistry(t *testing.T) (*tunnel.Registry, string) {
	t.Helper()
	registry := tunnel.NewRegistry(time.Minute, "", nil)
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		revision := ""
		machineID := r.URL.Query().Get("machine")
		if machineID == "" {
			machineID = "machine1"
		}
		registry.Upsert(&tunnel.MachineConn{
			MachineID: machineID, UnionID: "on_owner", BotmuxVersion: r.URL.Query().Get("version"),
			TeamSyncRev: &revision, Control: tunnel.NewControlSocket(conn),
		})
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}))
	t.Cleanup(server.Close)
	return registry, "ws" + strings.TrimPrefix(server.URL, "http")
}

func dialCapability(t *testing.T, registry *tunnel.Registry, base, version string) *websocket.Conn {
	t.Helper()
	return dialCapabilityMachine(t, registry, base, "machine1", version)
}

func dialCapabilityMachine(t *testing.T, registry *tunnel.Registry, base, machineID, version string) *websocket.Conn {
	t.Helper()
	conn, _, err := websocket.DefaultDialer.Dial(base+"/?machine="+machineID+"&version="+version, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	// The HTTP handler has no per-connection channel field, so poll the registry
	// snapshot instead of adding synchronization to production code.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		machine, ok := registry.Get(machineID)
		if ok && machine.BotmuxVersion == version {
			return conn
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("%s connection did not register", version)
	return nil
}

func readTeamSync(t *testing.T, conn *websocket.Conn, timeout time.Duration) (*Message, error) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	var message Message
	if err := conn.ReadJSON(&message); err != nil {
		return nil, err
	}
	return &message, nil
}

type blockingListTeamsRepository struct {
	store.Repository
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (r *blockingListTeamsRepository) ListTeamsForUser(ctx context.Context, unionID string) ([]store.TeamDoc, error) {
	r.once.Do(func() { close(r.started) })
	<-r.release
	return r.Repository.ListTeamsForUser(ctx, unionID)
}

func TestMaybeSendTeamSyncDoesNotDeliverToReplacedLegacyControl(t *testing.T) {
	f := newHallFixture(t, "oc_hall")
	f.service.SetFeishuWrites(false)
	if err := f.repo.PutTeamExternalBot(context.Background(), "team1", store.TeamExternalBot{AppID: "cli_ext", UnionID: "on_ext", Name: "Outside", RegisteredBy: "on_owner", RegisteredAt: 1}); err != nil {
		t.Fatal(err)
	}
	registry, base := newCapabilityRegistry(t)
	f.service.registry = registry
	wrapper := &blockingListTeamsRepository{Repository: f.repo, started: make(chan struct{}), release: make(chan struct{})}
	f.service.repository = wrapper
	_ = dialCapability(t, registry, base, "v3.59.22")
	done := make(chan error, 1)
	go func() { done <- f.service.MaybeSendTeamSync(context.Background(), "machine1", "") }()
	<-wrapper.started
	legacy := dialCapability(t, registry, base, "v3.59.21")
	close(wrapper.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	type readResult struct {
		message *Message
		err     error
	}
	legacyRead := make(chan readResult, 1)
	go func() {
		var message Message
		err := legacy.ReadJSON(&message)
		legacyRead <- readResult{message: &message, err: err}
	}()
	select {
	case got := <-legacyRead:
		t.Fatalf("replaced legacy control received predecessor payload: %+v err=%v", got.message, got.err)
	case <-time.After(100 * time.Millisecond):
	}
	// The next heartbeat uses the legacy snapshot itself and receives the
	// filtered payload on that same live control.
	if err := f.service.MaybeSendTeamSync(context.Background(), "machine1", ""); err != nil {
		t.Fatal(err)
	}
	var got readResult
	select {
	case got = <-legacyRead:
	case <-time.After(time.Second):
		t.Fatal("legacy control did not receive its own filtered payload")
	}
	if got.err != nil {
		t.Fatal(got.err)
	}
	message := got.message
	for _, team := range message.Teams {
		for _, bot := range team.Bots {
			if bot.External {
				t.Fatalf("legacy control received external entry: %+v", bot)
			}
		}
	}
}

func TestPushToMembersDeliversRevocationBeforeSlowFeishuCleanup(t *testing.T) {
	f := newHallFixture(t, "oc_hall")
	if err := f.repo.PutTeamExternalBot(context.Background(), "team1", store.TeamExternalBot{AppID: "cli_ext", Name: "Outside", RegisteredBy: "on_owner", RegisteredAt: 1}); err != nil {
		t.Fatal(err)
	}
	if removed, err := f.repo.RemoveTeamExternalBot(context.Background(), "team1", "cli_ext", "on_owner", "on_owner"); err != nil || !removed {
		t.Fatalf("remove = %v err=%v", removed, err)
	}
	registry, base := newCapabilityRegistry(t)
	f.service.registry = registry
	conn := dialCapability(t, registry, base, "v3.59.22")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/open-apis/auth/v3/tenant_access_token/internal" {
			_, _ = w.Write([]byte(`{"code":0,"tenant_access_token":"test-token","expire":7200}`))
			return
		}
		if r.Method == http.MethodDelete {
			time.Sleep(300 * time.Millisecond)
		}
		_, _ = w.Write([]byte(`{"code":0,"data":{"invalid_id_list":[]}}`))
	}))
	defer server.Close()
	f.service.feishu = feishu.NewClient(server.URL, "cli_platform", "secret", nil)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- f.service.PushToMembers(ctx, "team1") }()
	message, err := readTeamSync(t, conn, 150*time.Millisecond)
	if err != nil {
		t.Fatalf("revocation was blocked by Feishu cleanup: %v", err)
	}
	for _, team := range message.Teams {
		for _, bot := range team.Bots {
			if bot.AppID == "cli_ext" {
				t.Fatalf("revoked external bot remained in payload: %+v", bot)
			}
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestPushToMembersDeliversToEveryMachineBeforeSlowCleanup(t *testing.T) {
	f := newHallFixture(t, "oc_hall")
	if err := f.repo.PutTeamExternalBot(context.Background(), "team1", store.TeamExternalBot{AppID: "cli_ext", Name: "Outside", RegisteredBy: "on_owner", RegisteredAt: 1}); err != nil {
		t.Fatal(err)
	}
	if removed, err := f.repo.RemoveTeamExternalBot(context.Background(), "team1", "cli_ext", "on_owner", "on_owner"); err != nil || !removed {
		t.Fatalf("remove = %v err=%v", removed, err)
	}
	registry, base := newCapabilityRegistry(t)
	f.service.registry = registry
	first := dialCapabilityMachine(t, registry, base, "machine1", "v3.59.22")
	second := dialCapabilityMachine(t, registry, base, "machine2", "v3.59.22")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/open-apis/auth/v3/tenant_access_token/internal" {
			_, _ = w.Write([]byte(`{"code":0,"tenant_access_token":"test-token","expire":7200}`))
			return
		}
		if r.Method == http.MethodDelete {
			time.Sleep(300 * time.Millisecond)
		}
		_, _ = w.Write([]byte(`{"code":0,"data":{"invalid_id_list":[]}}`))
	}))
	defer server.Close()
	f.service.feishu = feishu.NewClient(server.URL, "cli_platform", "secret", nil)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- f.service.PushToMembers(ctx, "team1") }()
	for _, conn := range []*websocket.Conn{first, second} {
		message, err := readTeamSync(t, conn, 150*time.Millisecond)
		if err != nil {
			t.Fatalf("a member was starved by Feishu cleanup: %v", err)
		}
		for _, team := range message.Teams {
			for _, bot := range team.Bots {
				if bot.AppID == "cli_ext" {
					t.Fatalf("revoked external bot remained in payload: %+v", bot)
				}
			}
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
