package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/botmux-ai/botmux-platform/internal/auth"
	"github.com/botmux-ai/botmux-platform/internal/proxy"
	"github.com/botmux-ai/botmux-platform/internal/store"
	"github.com/botmux-ai/botmux-platform/internal/tunnel"
)

// Handler-level counterparts of test/server-machines-bind.test.ts: the bind
// CAS runs before a machine token is minted.

func bindRequest(t *testing.T, a *Apex, unionID, machineID string) *httptest.ResponseRecorder {
	t.Helper()
	code := auth.IssueBindToken(a.Config, auth.BindIdentity{UnionID: unionID, OwnerName: unionID + "-name"})
	body, _ := json.Marshal(map[string]string{"code": code, "machineId": machineID})
	request := httptest.NewRequest(http.MethodPost, "http://localhost/api/bind", strings.NewReader(string(body)))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	a.ServeHTTP(recorder, request)
	return recorder
}

func bindTestApex(t *testing.T, repository store.Repository) *Apex {
	t.Helper()
	cfg := machineRouteTestConfig()
	cfg.BindCodeTTL = time.Minute
	cfg.MachineTokenTTL = time.Hour
	registry := tunnel.NewRegistry(time.Minute, "pod-a:8080", nil)
	t.Cleanup(func() { _ = registry.Close() })
	return &Apex{Config: cfg, Registry: registry, Repository: repository}
}

func TestBindGivesFreshIDWhenMachineOwnedByAnotherUser(t *testing.T) {
	t.Parallel()
	repository := newMemoryRepository()
	a := bindTestApex(t, repository)
	if rec := bindRequest(t, a, "owner", machineRouteTestID); rec.Code != http.StatusOK {
		t.Fatalf("first bind = %d %s", rec.Code, rec.Body.String())
	}
	// Another user presenting the same id (copied ~/.botmux, shared HOME,
	// machine image) is bound as a new machine; the owner's record is kept.
	rec := bindRequest(t, a, "intruder", machineRouteTestID)
	var other struct {
		MachineID    string `json:"machineId"`
		MachineToken string `json:"machineToken"`
		Reassigned   bool   `json:"reassigned"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &other); err != nil || rec.Code != http.StatusOK || !other.Reassigned {
		t.Fatalf("conflicting bind = %d %s", rec.Code, rec.Body.String())
	}
	if other.MachineID == machineRouteTestID || !machineIDPattern.MatchString(other.MachineID) {
		t.Fatalf("conflicting bind reused the owned id: %q", other.MachineID)
	}
	claims, err := auth.VerifyMachineToken(a.Config, other.MachineToken)
	if err != nil || claims.MachineID != other.MachineID || claims.UnionID != "intruder" {
		t.Fatalf("token = %+v err = %v", claims, err)
	}
	doc, err := repository.GetMachine(context.Background(), machineRouteTestID)
	if err != nil || doc.UnionID != "owner" {
		t.Fatalf("owner doc = %+v err = %v", doc, err)
	}
	fresh, err := repository.GetMachine(context.Background(), other.MachineID)
	if err != nil || fresh.UnionID != "intruder" {
		t.Fatalf("fresh doc = %+v err = %v", fresh, err)
	}
	// The same owner re-binding (reinstall) keeps the id.
	rec = bindRequest(t, a, "owner", machineRouteTestID)
	var body struct {
		MachineID    string `json:"machineId"`
		MachineToken string `json:"machineToken"`
		Reassigned   bool   `json:"reassigned"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || rec.Code != http.StatusOK || body.MachineID != machineRouteTestID || body.MachineToken == "" || body.Reassigned {
		t.Fatalf("rebind = %d %s", rec.Code, rec.Body.String())
	}
}

func TestBindNeverReusesRetiredMachineID(t *testing.T) {
	t.Parallel()
	repository := newMemoryRepository()
	ctx := context.Background()
	if _, err := repository.BindMachineCAS(ctx, machineRouteTestID, "owner", "Owner"); err != nil {
		t.Fatal(err)
	}
	if err := repository.RetireMachine(ctx, machineRouteTestID); err != nil {
		t.Fatal(err)
	}
	a := bindTestApex(t, repository)
	rec := bindRequest(t, a, "owner", machineRouteTestID)
	var body struct {
		MachineID    string `json:"machineId"`
		MachineToken string `json:"machineToken"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("bind = %d %s", rec.Code, rec.Body.String())
	}
	if body.MachineID == machineRouteTestID || !machineIDPattern.MatchString(body.MachineID) {
		t.Fatalf("retired id was reused: %q", body.MachineID)
	}
	claims, err := auth.VerifyMachineToken(a.Config, body.MachineToken)
	if err != nil || claims.MachineID != body.MachineID {
		t.Fatalf("machine token = %+v err = %v", claims, err)
	}
	fresh, err := repository.GetMachine(ctx, body.MachineID)
	if err != nil || fresh.Retired() || fresh.UnionID != "owner" {
		t.Fatalf("fresh doc = %+v err = %v", fresh, err)
	}
	if old, _ := repository.GetMachine(ctx, machineRouteTestID); !old.Retired() {
		t.Fatalf("tombstone revived: %+v", old)
	}
}

func TestBindAdvertisesFlatSubdomainSeparatorOnlyWhenConfigured(t *testing.T) {
	t.Parallel()
	repository := newMemoryRepository()
	a := bindTestApex(t, repository)
	rec := bindRequest(t, a, "owner", machineRouteTestID)
	var defaultPayload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &defaultPayload); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("default bind = %d %s", rec.Code, rec.Body.String())
	}
	if _, exists := defaultPayload["subdomainSeparator"]; exists {
		t.Fatalf("default bind should omit subdomainSeparator, got %v", defaultPayload)
	}

	a.Config.MachineSubdomainSeparator = "-"
	rec = bindRequest(t, a, "owner", machineRouteTestID)
	var flatPayload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &flatPayload); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("flat bind = %d %s", rec.Code, rec.Body.String())
	}
	if flatPayload["subdomainSeparator"] != "-" {
		t.Fatalf("flat bind subdomainSeparator = %v, want \"-\"", flatPayload["subdomainSeparator"])
	}
	for _, surface := range []proxy.MachineSurface{proxy.SurfaceDashboard, proxy.SurfaceTerminal} {
		host := proxy.MachineHostname(a.Config, machineRouteTestID, surface)
		if _, ok := proxy.MatchMachineSubdomainRoute(a.Config, host); !ok {
			t.Fatalf("flat bind returned unroutable %s host %q", surface, host)
		}
	}

	// Overlong machine IDs that would exceed RFC 1035's 63-octet first label
	// must be rejected instead of succeeding with an unroutable flat hostname.
	overlongID := strings.Repeat("a", 60)
	rec = bindRequest(t, a, "owner", overlongID)
	if rec.Code != http.StatusBadRequest || rec.Body.String() != `{"error":"invalid_machine_id"}` {
		t.Fatalf("overlong flat bind = %d %s, want 400 invalid_machine_id", rec.Code, rec.Body.String())
	}
	if _, err := repository.GetMachine(context.Background(), overlongID); err == nil {
		t.Fatalf("overlong machine ID %q should not be persisted", overlongID)
	}

	// Asymmetric terminal prefix overflow must also be rejected.
	a.Config.TerminalSubdomainPrefix = strings.Repeat("t", 40) + "-"
	rec = bindRequest(t, a, "owner", strings.Repeat("b", 20))
	if rec.Code != http.StatusBadRequest || rec.Body.String() != `{"error":"invalid_machine_id"}` {
		t.Fatalf("terminal-overflow flat bind = %d %s, want 400 invalid_machine_id", rec.Code, rec.Body.String())
	}
}

type unavailableBindRepository struct{ store.Repository }

func (unavailableBindRepository) BindMachineCAS(context.Context, string, string, string) (store.BindResult, error) {
	return "", store.ErrUnavailable
}

func TestBindFailsClosedWhenStoreUnavailable(t *testing.T) {
	t.Parallel()
	a := bindTestApex(t, unavailableBindRepository{Repository: newMemoryRepository()})
	rec := bindRequest(t, a, "owner", machineRouteTestID)
	if rec.Code != http.StatusServiceUnavailable || rec.Body.String() != `{"error":"store_unavailable"}` {
		t.Fatalf("bind = %d %s", rec.Code, rec.Body.String())
	}
}

func TestUnbindRetiresAndIsIdempotent(t *testing.T) {
	t.Parallel()
	repository := machineRouteRepository(t, "owner")
	a := bindTestApex(t, repository)
	for i := 0; i < 2; i++ {
		recorder := httptest.NewRecorder()
		a.ServeHTTP(recorder, machineRouteRequest(a.Config, http.MethodPost, "/api/machines/"+machineRouteTestID+"/unbind", ""))
		if recorder.Code != http.StatusOK || recorder.Body.String() != `{"ok":true}` {
			t.Fatalf("unbind #%d = %d %s", i+1, recorder.Code, recorder.Body.String())
		}
		doc, err := repository.GetMachine(context.Background(), machineRouteTestID)
		if err != nil || !doc.Retired() {
			t.Fatalf("unbind #%d doc = %+v err = %v", i+1, doc, err)
		}
	}
	machines, err := repository.ListMachinesForUser(context.Background(), "owner")
	if err != nil || len(machines) != 0 {
		t.Fatalf("retired machine still listed: %+v err = %v", machines, err)
	}
}
