package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/botmux-ai/botmux-platform/internal/feishu"
)

// TestCreateGroupPersistsChatAfterCancelDuringFeishuCreate reproduces the
// disconnect-before-response window one layer earlier than the persist guard:
// the client cancels while Feishu is still committing the group. The whole
// create call must run on a detached bounded context so the committed chatID is
// still persisted and remains enumerable by revocation.
func TestCreateGroupPersistsChatAfterCancelDuringFeishuCreate(t *testing.T) {
	h := newGroupsHarness(t)
	h.seedAlice(agentBot("cli_a", "AgentA"))
	h.optIn("m-alice", "cli_a")

	createStarted := make(chan struct{})
	releaseCreate := make(chan struct{})
	var startOnce sync.Once
	fs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/tenant_access_token/internal"):
			_, _ = io.WriteString(w, `{"code":0,"tenant_access_token":"tok","expire":7200}`)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/chats"):
			startOnce.Do(func() { close(createStarted) })
			<-releaseCreate
			_, _ = io.WriteString(w, `{"code":0,"data":{"chat_id":"oc_new"}}`)
		default:
			_, _ = io.WriteString(w, `{"code":0,"data":{}}`)
		}
	}))
	defer fs.Close()
	h.apex.Feishu = feishu.NewClient(fs.URL, "cli_platform", "sec", nil)

	reqCtx, cancel := context.WithCancel(context.Background())
	body, _ := json.Marshal(map[string]any{"teamId": "t1", "appIds": []string{"cli_a"}, "name": "task"})
	req := httptest.NewRequest(http.MethodPost, "/v1/machine/groups", bytes.NewReader(body)).WithContext(reqCtx)
	req.Header.Set("Authorization", "Bearer "+h.aliceToken())
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	done := make(chan struct{})
	go func() {
		defer close(done)
		h.apex.handleMachineGroupsAPI(rec, req)
	}()

	select {
	case <-createStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("Feishu create was never reached")
	}
	// The client goes away while Feishu has the create in flight.
	cancel()
	time.Sleep(50 * time.Millisecond)
	close(releaseCreate)

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("create handler did not finish after releasing Feishu")
	}

	team, err := h.repository.GetTeam(context.Background(), "t1")
	if err != nil {
		t.Fatal(err)
	}
	for _, chatID := range team.GroupChatIDs {
		if chatID == "oc_new" {
			return
		}
	}
	t.Fatalf("committed group chatID lost after cancel during create: status=%d body=%s groups=%+v",
		rec.Code, rec.Body.String(), team.GroupChatIDs)
}
