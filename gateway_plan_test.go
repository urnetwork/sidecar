//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !windows

// A real grant, token, recorder and front. The scripted provider cannot
// contact any network. All grant changes use the same sealed desktop files.
package sidecar

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

// A synthetic provider's personal row and its local desktop.
func testPlanDesktop(t *testing.T) *testGatewayRecordWorld {
	t.Helper()
	world := newTestGatewayRecordWorld(t)
	world.caller.loopback = true
	world.caller.Store.planDevice = func() bool { return true }
	path := &planPath{infer: DefaultInferSettings()}
	rows := path.entries(&planSelection{path: path}, &PlanDefinition{Id: PlanIdGrok, Name: "Grok"}, &PlanLogin{ModelsAtMs: 1, Models: []planListedModel{{Id: "plain", Visible: true, ContextWindow: 8192, Efforts: []InferEffort{InferEffortHigh}}}})
	catalog, err := newInferCatalog(append(world.router.catalog.Entries(), rows...), nil, "", path.infer)
	if err != nil {
		t.Fatal(err)
	}
	world.router.catalog = catalog
	return world
}

// The same risk text the CLI user confirms.
func testPlanSwitch(t *testing.T, caller *GatewayCaller, on bool) {
	t.Helper()
	warning, err := PlanGatewayWarning(PlanIdGrok, caller.Grant.Harness)
	if err != nil {
		t.Fatal(err)
	}
	if err := caller.Store.setPlan(t.Context(), SidecarActConfirmed, &DaemonPlanGatewayParams{Plan: PlanIdGrok, Harness: caller.Grant.Harness, Warning: warning, On: on}); err != nil {
		t.Fatal(err)
	}
}

// Another desktop and a restarted instance distinguish the scope of the file.
func TestPlanGatewayOffByDefaultPerHarness(t *testing.T) {
	first, other := testPlanDesktop(t), testPlanDesktop(t)
	if first.caller.allowsPlan(PlanIdGrok) {
		t.Fatal("on at install")
	}
	testPlanSwitch(t, first.caller, true)
	if !first.caller.allowsPlan(PlanIdGrok) || other.caller.allowsPlan(PlanIdGrok) || first.caller.allowsPlan(PlanIdChatGpt) {
		t.Fatal("switch escaped the selected grant")
	}
	reopened := first.testGatewayWorld.network.reopen(first.settings, first.testGatewayWorld.clock)
	reopened.planDevice = func() bool { return true }
	first.caller.Store = reopened
	if !first.caller.allowsPlan(PlanIdGrok) {
		t.Fatal("switch lost at restart")
	}
}

// A desktop approval cannot enable the same program in a container. A stale
// switch, a local peer and an outdated caller must still fail the live check.
func TestPlanGatewayDesktopSwitchExcludesContainers(t *testing.T) {
	world := testPlanDesktop(t)
	store := world.caller.Store
	grant, _, err := store.Make(t.Context(), &GatewayGrantArgs{
		Harness: world.caller.Grant.Harness, AgentLabel: "container", AgentId: NewId(), container: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := store.mint(t.Context(), grant.GrantId, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	testPlanSwitch(t, world.caller, true)
	container := world.callerOf(token)
	if !world.caller.allowsPlan(PlanIdGrok) || !container.Grant.Container || len(container.Grant.Plans) != 0 {
		t.Fatal("desktop switch applied to the wrong grants")
	}
	err = store.change(func(grants []*GatewayGrant, _ map[[sha256.Size]byte]*GatewayTokenRecord) ([]*GatewayGrant, error) {
		for _, entry := range grants {
			if entry.GrantId == grant.GrantId {
				entry.Plans = []string{PlanIdGrok}
				return grants, nil
			}
		}
		return nil, ErrGatewayGrantUnknown
	})
	if err != nil {
		t.Fatal(err)
	}
	container = world.callerOf(token)
	container.loopback = true
	if len(container.Grant.Plans) != 1 || container.allowsPlan(PlanIdGrok) {
		t.Fatal("container could use a stale switch")
	}
	container.Grant.Container = false
	if container.allowsPlan(PlanIdGrok) {
		t.Fatal("cached caller bypassed the live container grant")
	}
	testPlanSwitch(t, world.caller, false)
	if world.caller.allowsPlan(PlanIdGrok) || len(world.callerOf(token).Grant.Plans) != 0 {
		t.Fatal("turning the plan off left an active switch")
	}
}

// The list is filtered by the grant in addition to the ordinary model globs.
func TestPlanGatewayOtherHarnessSeesNothing(t *testing.T) {
	world := testPlanDesktop(t)
	testPlanSwitch(t, world.caller, true)
	grant, _, err := world.caller.Store.Make(t.Context(), &GatewayGrantArgs{Harness: "claude", AgentLabel: "work", AgentId: NewId()})
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := world.caller.Store.Mint(t.Context(), grant.GrantId, nil)
	if err != nil {
		t.Fatal(err)
	}
	other := world.callerOf(token)
	other.loopback = true
	for _, caller := range []*GatewayCaller{world.caller, other} {
		catalog, refused := world.fronts.callerCatalog(t.Context(), caller)
		if refused != nil {
			t.Fatal(refused)
		}
		_, err := catalog.Resolve("grok-plain-high", "")
		if (err == nil) != (caller == world.caller) {
			t.Fatal("wrong harness catalog")
		}
	}
}

// A third new call is held outside the recorder until a slot is free.
func TestPlanGatewayTwoCallsAtOnce(t *testing.T) {
	world := testPlanDesktop(t)
	testPlanSwitch(t, world.caller, true)
	first, err := world.caller.openPlan(PlanIdGrok)
	if err != nil {
		t.Fatal(err)
	}
	second, err := world.caller.openPlan(PlanIdGrok)
	if err != nil {
		t.Fatal(err)
	}
	defer second()
	if _, err := world.caller.openPlan(PlanIdGrok); !errors.Is(err, errGatewayPlanBusy) {
		t.Fatal("third call was admitted")
	}
	first()
	first()
	next, err := world.caller.openPlan(PlanIdGrok)
	if err != nil {
		t.Fatal(err)
	}
	next()
}

// An old authenticated caller has to observe withdrawal before dispatch.
func TestPlanGatewayOffEndsNextCall(t *testing.T) {
	world := testPlanDesktop(t)
	testPlanSwitch(t, world.caller, true)
	testPlanSwitch(t, world.caller, false)
	body := strings.ReplaceAll(testGatewayCodexBody(true), "chutes-kimi-k3-tee-high", "grok-plain-high")
	result := world.serve(gatewayResponsesFront{}, body, nil)
	var refusal struct {
		Error struct {
			Code  string `json:"code"`
			Param string `json:"param"`
		} `json:"error"`
	}
	if result.Code != http.StatusForbidden || len(world.router.inferred()) != 0 || json.Unmarshal(result.Body.Bytes(), &refusal) != nil ||
		refusal.Error.Code != string(InferErrorModelRefused) || refusal.Error.Param != "model" {
		t.Fatalf("disabled switch exposed an account or admitted a call: %d", result.Code)
	}
}

// Install and reinstall have no switch parameter. A stale grant cannot carry
// its permission to a different agent.
func TestPlanGatewayInstallNeverTurnsItOn(t *testing.T) {
	world := testPlanDesktop(t)
	grant := world.caller.Grant
	for range 2 {
		if _, _, err := world.caller.Store.Make(t.Context(), &GatewayGrantArgs{Harness: grant.Harness, AgentLabel: grant.AgentLabel, AgentId: grant.AgentId}); err != nil {
			t.Fatal(err)
		}
		if world.caller.allowsPlan(PlanIdGrok) {
			t.Fatal("install granted access")
		}
	}
}

// Neither a non-person nor any caller who skipped the warning gets access.
func TestPlanGatewayNoAgentMcpOrServer(t *testing.T) {
	world := testPlanDesktop(t)
	warning, _ := PlanGatewayWarning(PlanIdGrok, "codex")
	args := &DaemonPlanGatewayParams{Harness: "codex", Plan: PlanIdGrok, Warning: warning, On: true}
	for _, origin := range []SidecarActOrigin{SidecarActMcp, SidecarActHook, SidecarActUnconfirmed} {
		if world.caller.Store.setPlan(t.Context(), origin, args) == nil {
			t.Fatal("granted without the person")
		}
	}
	args.Warning = ""
	if world.caller.Store.setPlan(t.Context(), SidecarActConfirmed, args) == nil {
		t.Fatal("missing warning")
	}
	if _, err := PlanGatewayWarning("other", "codex"); err == nil {
		t.Fatal("an unknown plan was offered")
	}
	testPlanSwitch(t, world.caller, true)
	world.caller.loopback = false
	if world.caller.allowsPlan(PlanIdGrok) {
		t.Fatal("non-loopback access")
	}
}

// Authentication follows the token's original harness, never a client header.
func TestPlanGatewayPastedTokenStillThatHarness(t *testing.T) {
	world := testPlanDesktop(t)
	testPlanSwitch(t, world.caller, true)
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/v1/models", nil)
	req.Header.Set("Authorization", "Bearer "+world.token)
	req.Header.Set("User-Agent", "claude")
	for _, addr := range []string{"127.0.0.1:8000", "[::1]:8000", "192.0.2.1:8000", ""} {
		req.RemoteAddr = addr
		caller, _, err := world.server.authenticate(req)
		if err != nil || caller.Grant.Harness != "codex" || caller.allowsPlan(PlanIdGrok) != (addr == "127.0.0.1:8000" || addr == "[::1]:8000") {
			t.Fatalf("peer %q: %v", addr, err)
		}
	}
}

// The current host role is checked again on each use.
func TestPlanGatewayNotInEnclave(t *testing.T) {
	world := testPlanDesktop(t)
	testPlanSwitch(t, world.caller, true)
	world.caller.Store.planDevice = func() bool { return false }
	if world.caller.allowsPlan(PlanIdGrok) {
		t.Fatal("host without a personal login can reach the plan")
	}
}

// Drive a whole stream through the session recorder, then replay its private
// item under the original company and a different company.
func TestPlanGatewayRecordedWhole(t *testing.T) {
	world := testPlanDesktop(t)
	testPlanSwitch(t, world.caller, true)
	carry := &planReasoning{Provider: PlanIdGrok, Items: [][]byte{[]byte(`{"type":"reasoning","encrypted_content":"private-reasoning"}`)}}
	world.router.script(&testGatewayTurn{text: []string{"done"}, usage: &InferUsage{InputTokens: 13, OutputTokens: 2, planReasoning: carry}})
	body := strings.ReplaceAll(testGatewayCodexBody(true), "chutes-kimi-k3-tee-high", "grok-plain-high")
	result := world.serve(gatewayResponsesFront{}, body, nil)
	if result.Code != http.StatusOK || strings.Contains(result.Body.String(), "private-reasoning") {
		t.Fatalf("gateway stream: %d", result.Code)
	}
	completed := testGatewayCompleted(t, result.Body.String())
	calls := world.modelCalls()
	if len(calls) != 1 || calls[0].GetContext() == nil || calls[0].GetRoute() != RecordModelCallRoutePlan || calls[0].GetReportedMicroUsd() != 0 || calls[0].GetInputTokens() != 13 || len(world.drafts(RecordKindSessionEntry)) < 3 {
		t.Fatal("incomplete encrypted record")
	}
	history, err := json.Marshal(map[string]any{"input": completed.output})
	if err != nil {
		t.Fatal(err)
	}
	for _, provider := range []string{PlanIdGrok, PlanIdChatGpt} {
		assistant := &InferMessage{Role: InferRoleAssistant}
		prepared := &gatewayPreparedCall{key: world.front.key, caller: world.caller, request: &InferRequest{Model: provider + "-plain-high", Messages: []*InferMessage{assistant}, gatewayPlan: world.caller.allowsPlan}}
		prepared.restorePlanCarry(history)
		if (assistant.planReasoning != nil) != (provider == PlanIdGrok) || assistant.Reasoning != "" {
			t.Fatalf("replay for %s", provider)
		}
	}
}

// A session of several responses, some without a private item and some another company's. Each item goes back with its
// own response's message, in both fronts' histories, and a history the messages do not match gives none.
func TestPlanGatewayReplayKeepsItsOwnTurn(t *testing.T) {
	world := testPlanDesktop(t)
	testPlanSwitch(t, world.caller, true)
	prepared := func(provider string, messages ...*InferMessage) *gatewayPreparedCall {
		return &gatewayPreparedCall{key: world.front.key, caller: world.caller, request: &InferRequest{Model: provider + "-plain-high", Messages: messages, gatewayPlan: world.caller.allowsPlan}}
	}
	blob := func(provider, name string) string {
		t.Helper()
		run := &gatewayCallRun{prepared: prepared(provider), fronts: world.fronts}
		sealed, err := run.sealPlanCarry(NewId(), &planReasoning{Provider: provider, Items: [][]byte{[]byte(`{"type":"reasoning","encrypted_content":"` + name + `"}`)}})
		if err != nil {
			t.Fatal(err)
		}
		return sealed
	}
	first, foreign, last := blob(PlanIdGrok, "first"), blob(PlanIdChatGpt, "foreign"), blob(PlanIdGrok, "last")
	responses := `{"model":"grok-plain-high","input":[{"role":"user","content":"one"},{"type":"message","role":"assistant","content":"answer one"},` +
		`{"type":"reasoning","summary":[],"encrypted_content":"` + first + `"},{"role":"user","content":"two"},` +
		`{"type":"function_call","call_id":"c","name":"read","arguments":"{}"},{"type":"function_call_output","call_id":"c","output":"file"},` +
		`{"type":"message","role":"assistant","content":"answer two"},{"type":"reasoning","summary":[],"encrypted_content":"` + foreign + `"},{"role":"user","content":"three"},` +
		`{"type":"reasoning","summary":[],"encrypted_content":"` + last + `"},{"type":"message","role":"assistant","content":"answer three"},{"role":"user","content":"four"}]}`
	messages := `{"model":"grok-plain-high","max_tokens":64,"messages":[{"role":"user","content":"one"},{"role":"assistant","content":[{"type":"text","text":"answer one"},` +
		`{"type":"thinking","thinking":"","signature":"` + first + `"}]},{"role":"user","content":"two"},` +
		`{"role":"assistant","content":[{"type":"tool_use","id":"c","name":"read","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"c","content":"file"}]},` +
		`{"role":"assistant","content":[{"type":"text","text":"answer two"},{"type":"thinking","thinking":"","signature":"` + foreign + `"}]},{"role":"user","content":"three"},` +
		`{"role":"assistant","content":[{"type":"thinking","thinking":"","signature":"` + last + `"},{"type":"text","text":"answer three"}]},{"role":"user","content":"four"}]}`
	for _, front := range []struct {
		name, body string
		translate  func(body []byte) (*InferRequest, *gatewayRequestOptions, *gatewayError)
	}{{name: "responses", body: responses, translate: gatewayTranslateResponses}, {name: "messages", body: messages, translate: gatewayTranslateMessages}} {
		for provider, want := range map[string][]string{PlanIdGrok: {"first", "", "", "last"}, PlanIdChatGpt: {"", "", "foreign", ""}} {
			translated, _, refusal := front.translate([]byte(front.body))
			if refusal != nil {
				t.Fatal(refusal)
			}
			call := prepared(provider, translated.Messages...)
			call.restorePlanCarry([]byte(front.body))
			got := []string{}
			for _, message := range call.request.Messages {
				if message.Role != InferRoleAssistant {
					continue
				}
				name := ""
				if message.planReasoning != nil {
					for _, item := range message.planReasoning.Items {
						var object struct {
							Content string `json:"encrypted_content"`
						}
						if err := json.Unmarshal(item, &object); err != nil {
							t.Fatal(err)
						}
						name += object.Content
					}
				}
				got = append(got, name)
			}
			if !slices.Equal(got, want) {
				t.Errorf("%s under %s replayed %q, want %q", front.name, provider, got, want)
			}
		}
		short := prepared(PlanIdGrok, &InferMessage{Role: InferRoleAssistant})
		short.restorePlanCarry([]byte(front.body))
		if short.request.Messages[0].planReasoning != nil {
			t.Errorf("%s gave a private item to a message it does not belong to", front.name)
		}
	}
}

// Both fronts receive rate-limit words with the reset, never a charge.
func TestPlanGatewayLimitInApiWords(t *testing.T) {
	world := testPlanDesktop(t)
	testPlanSwitch(t, world.caller, true)
	now := world.clock.Now()
	reset := now.Add(time.Minute).UnixMilli()
	world.router.checkRefusal = (&PlanLimit{Plan: PlanIdGrok, ResetAtMs: reset, RetryAtMs: reset}).failure(&PlanStore{limitOvers: map[Id]chan struct{}{}}, Id{})
	body := strings.ReplaceAll(testGatewayCodexBody(true), "chutes-kimi-k3-tee-high", "grok-plain-high")
	result := world.serve(gatewayResponsesFront{}, body, nil)
	if result.Code != http.StatusTooManyRequests || !strings.Contains(result.Body.String(), "rate_limit_error") || result.Header().Get("Retry-After") != "60" || len(world.router.inferred()) != 0 {
		t.Fatalf("gateway limit: %d, %s", result.Code, result.Body.String())
	}
}
