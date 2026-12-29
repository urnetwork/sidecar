//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

// The connected-services tools over MCP (tools_connections.go; CONN-M13-10): the daemon's catalog registers
// connections_list and service_call at §15.2's rows and never connection_request (Q-CONN-12); a service_call the
// component makes outward files kind 26 through the network's gate bound to the call's run and agent, every call judged
// a tainted run's (Q-CONN-14), and answers approval_pending at once; a read under a limited_use definition is refused
// service_model to a session no gateway handle covers, nothing read; connections_list gives the session's run the
// private mark first. The component is a stand-in that drives the env as the root's does (oauth_service_call.go), since
// a member's connection world lives in the root's own tests; the root's tests hold the component itself.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// §5.4's gate as service_call files through it: each action kept, each pending under one id.
type testMcpServiceGate struct {
	stateLock  sync.Mutex
	actions    []*sidecar.SidecarAction
	approvalId sidecar.Id
}

func (self *testMcpServiceGate) Authorize(ctx context.Context, action *sidecar.SidecarAction, decision *bridge.Signed) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.actions = append(self.actions, action)
	return &sidecar.ApprovalPendingError{ApprovalId: self.approvalId}
}

func (self *testMcpServiceGate) filed() []*sidecar.SidecarAction {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.actions)
}

// A tool network whose gate is the test's.
type testMcpServiceNetwork struct {
	*fakeMcpToolNetwork
	gate *testMcpServiceGate
}

func (self *testMcpServiceNetwork) Authorize(ctx context.Context, action *sidecar.SidecarAction, decision *bridge.Signed) error {
	return self.gate.Authorize(ctx, action, decision)
}

// An effect that never runs here: no call is approved in these tests.
type testMcpServiceEffect struct{}

func (self *testMcpServiceEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	return nil, sidecar.ErrSidecarEffectNotDone
}

// The component's stand-in: connections_list marks the run private and lists one connection; service_call reads under
// definition for a GET, else files kind 26 for the call through the env's gate, as the root's writeOutward does.
type testMcpServiceTools struct {
	stateLock  sync.Mutex
	envs       []*sidecar.ServiceToolEnv
	definition *sidecar.ServiceDefinition
	readCount  int
}

func (self *testMcpServiceTools) keep(env *sidecar.ServiceToolEnv) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.envs = append(self.envs, env)
}

func (self *testMcpServiceTools) Connections(ctx context.Context, env *sidecar.ServiceToolEnv, raw []byte) (*sidecar.HarnessToolResult, error) {
	self.keep(env)
	if err := env.MarkPrivate(ctx); err != nil {
		return nil, err
	}
	data, err := json.Marshal(&sidecar.ServiceConnectionsList{Kind: sidecar.ServiceToolConnectionsList, Connections: []*sidecar.ServiceListedConnection{{
		Label: "personal", Service: "google", Account: "bo@mail.example", State: sidecar.ConnectionStateActive, ServiceCall: true,
		Features: []*sidecar.ServiceListedFeature{{Name: "calendar", On: true}}}}, Services: []*sidecar.ServiceListedService{}})
	if err != nil {
		return nil, err
	}
	return &sidecar.HarnessToolResult{Text: string(data), Details: data, Trust: sidecar.HarnessToolTrusted}, nil
}

func (self *testMcpServiceTools) Call(ctx context.Context, env *sidecar.ServiceToolEnv, raw []byte) (*sidecar.HarnessToolResult, error) {
	self.keep(env)
	arguments := map[string]any{}
	if err := json.Unmarshal(raw, &arguments); err != nil {
		return nil, sidecar.ErrServiceToolArgs
	}
	if arguments["method"] == "GET" {
		if err := env.MarkRead(ctx, self.definition); err != nil {
			return nil, err
		}
		if err := env.Taint(ctx); err != nil {
			return nil, err
		}
		self.stateLock.Lock()
		self.readCount += 1
		self.stateLock.Unlock()
		return &sidecar.HarnessToolResult{Text: "status: 200\n\n{\"items\": []}", Trust: sidecar.HarnessToolUntrusted}, nil
	}
	stored, err := sidecar.ServiceWriteAction(&sidecar.ServiceWriteActionArgs{Call: &sidecar.ServiceCall{
		RepoId: sidecar.NewId(), Label: "personal", Service: "google", Account: "bo@mail.example", Method: "POST",
		Host: "www.googleapis.example", Path: "/calendar/v3/calendars/primary/events", Body: `{"summary":"Lunch with Bo"}`, HasBody: true,
		Class: sidecar.ServiceRuleWrite, Feature: "calendar", Ruled: true,
	}})
	if err != nil {
		return nil, err
	}
	_, err = env.Authorize(ctx, &sidecar.HarnessAuthorizeRequest{Kind: sidecar.SidecarActionServiceWrite, Action: stored,
		PolicyRisk: sidecar.SidecarRiskNormal, AgentAskedRisk: sidecar.SidecarRiskNormal, Effect: &testMcpServiceEffect{}})
	var pending *sidecar.ApprovalPendingError
	if errors.As(err, &pending) {
		approvalId := pending.ApprovalId
		return nil, &sidecar.ServiceToolError{Code: sidecar.ServiceCodeApprovalPending, Label: "personal", ApprovalId: &approvalId}
	}
	if err != nil {
		return nil, err
	}
	return nil, &sidecar.ServiceToolError{Code: sidecar.ServiceCodeRefused}
}

func (self *testMcpServiceTools) kept() []*sidecar.ServiceToolEnv {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.envs)
}

// The env with the two tools registered, its network's gate the test's, its component the stand-in.
func newTestMcpServiceEnv(t *testing.T, definition *sidecar.ServiceDefinition) (*testToolEnv, *testMcpServiceGate, *testMcpServiceTools) {
	t.Helper()
	env := newTestToolEnvWith(t, addConnectionsTools)
	gate := &testMcpServiceGate{approvalId: sidecar.NewId()}
	env.daemon.hostNetwork(env.networkId, &testMcpServiceNetwork{fakeMcpToolNetwork: env.tools, gate: gate})
	tools := &testMcpServiceTools{definition: definition}
	toolsOf := mcpServiceToolsOf
	mcpServiceToolsOf = func(call *McpCall) (mcpServiceTools, error) { return tools, nil }
	t.Cleanup(func() { mcpServiceToolsOf = toolsOf })
	return env, gate, tools
}

// The daemon's catalog registers connections_list (R) and service_call (W that may act) at their rows, with §25.9's
// arguments and the network beside them, and no tool by which a model asks the person for a connection.
func TestMcpHasNoConnectionRequest(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	server := newTestMcpServer(newFakeMcpDaemon(), clock)
	catalog := NewDaemonMcpCatalog(server, nil)
	if err := checkMcpCatalog(catalog); err != nil {
		t.Fatal(err)
	}
	tools := map[string]*mcpCatalogTool{}
	for _, tool := range catalog.sorted() {
		tools[tool.tool.Name] = tool
	}
	if tool, ok := tools[sidecar.ServiceToolConnectionsList]; !ok || tool.tier != McpTierRead || tool.mayAct {
		t.Fatalf("connections_list: %v", ok)
	}
	call, ok := tools[sidecar.ServiceToolCall]
	if !ok || call.tier != McpTierWrite || !call.mayAct || call.multiUse {
		t.Fatalf("service_call: %v", ok)
	}
	encoded, err := json.Marshal(call.tool.InputSchema)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"connection", "method", "path", "query", "body", mcpNetworkArgumentName} {
		if !strings.Contains(string(encoded), `"`+key+`"`) {
			t.Errorf("service_call takes no %s: %s", key, encoded)
		}
	}
	for name := range tools {
		if strings.Contains(name, "connection_request") {
			t.Errorf("MCP registers %s", name)
		}
	}
	for _, design := range mcpCatalogDesign {
		if design.name == "connection_request" {
			t.Errorf("§16.5's table names connection_request for MCP")
		}
	}
}

// service_call from an untainted session files kind 26 through the network's gate, bound to the call's run and the
// session's agent, judged a tainted run's (Q-CONN-14), and answers approval_pending with the request's id at once;
// nothing taints the run. connections_list gives the run the private mark before it answers.
func TestMcpServiceCallWritesKind26(t *testing.T) {
	env, gate, tools := newTestMcpServiceEnv(t, &sidecar.ServiceDefinition{ModelRule: sidecar.ServiceModelAny})
	if env.network.runs.Tainted(env.runId) {
		t.Fatal("the session's run reads tainted")
	}
	response := env.callTool(env.conn("2025-06-18"), "2025-06-18", sidecar.ServiceToolCall, map[string]any{"connection": "personal",
		"method": "POST", "path": "/calendar/v3/calendars/primary/events", "body": map[string]any{"summary": "Lunch with Bo"}})
	envelope := testEnvelopeOf(t, response)
	out := &mcpServiceCallOut{}
	if err := json.Unmarshal(envelope.Data, out); err != nil {
		t.Fatal(err)
	}
	if out.Status != mcpServiceStatusApprovalPending || out.ApprovalId != gate.approvalId.String() || out.Text != "" {
		t.Fatalf("the answer %+v", out)
	}
	filed := gate.filed()
	if len(filed) != 1 || filed[0].Kind != sidecar.SidecarActionServiceWrite || filed[0].RunId == nil || *filed[0].RunId != env.runId {
		t.Fatalf("the actions filed %+v", filed)
	}
	envs := tools.kept()
	if len(envs) != 1 || !envs[0].CountsTainted || envs[0].RunId != env.runId || envs[0].Ask != nil || envs[0].Container {
		t.Fatalf("the env %+v", envs)
	}
	if env.network.runs.Tainted(env.runId) {
		t.Error("a write's filing tainted its run")
	}

	listed := env.callTool(env.conn("2025-06-18"), "2025-06-18", sidecar.ServiceToolConnectionsList, map[string]any{})
	list := &sidecar.ServiceConnectionsList{}
	if err := json.Unmarshal(testEnvelopeOf(t, listed).Data, list); err != nil || len(list.Connections) != 1 || list.Connections[0].Label != "personal" {
		t.Fatalf("connections_list answered %s: %v", listed.Result, err)
	}
	marks, err := env.network.runs.Marks(env.runId)
	if err != nil || !slices.Contains(marks, sidecar.HarnessMarkPrivate.Names()[0]) {
		t.Fatalf("the run's marks %v, %v", marks, err)
	}
}

// A stand-in on a device that cannot ask the person answers with the device that can, as no error a harness sends again:
// it once read as a network with no connected services (HUMAN-7, DESIGN-COMPUTE 37.15).
func TestMcpServiceCallNoPrivateDialog(t *testing.T) {
	refusal := fmt.Errorf("%w, such as dana-phone", sidecar.ErrHumanInputUnavailable)
	var told *McpError
	if err := mcpServiceError(refusal); !errors.As(err, &told) {
		t.Fatalf("the refusal is no tool error: %v", err)
	}
	if told.Code != McpCodeUnavailable || told.Retryable || told.Message != refusal.Error() {
		t.Fatalf("the refusal answers %+v", told)
	}
}

// The service component itself on a device with no private dialog, asked over MCP for a call that holds a stand-in: the
// same answer, which its refusal once hid under the code of a call that the network's rules refuse (HUMAN-7).
func TestMcpServiceCallOnADeviceThatCannotAsk(t *testing.T) {
	component, err := sidecar.NewServiceComponent(&sidecar.ServiceComponentArgs{
		Store:   func() (*sidecar.ConnectionStore, error) { return nil, errors.New("no store in this test") },
		Client:  func() (*sidecar.ConnectionClient, error) { return nil, errors.New("no client in this test") },
		Policy:  func() (*sidecar.ComputePolicyView, error) { return nil, errors.New("no policy in this test") },
		Secrets: func() (*sidecar.SecretMatcher, error) { return nil, errors.New("no secrets in this test") },
		Entries: &testMcpServiceEntries{},
	})
	if err != nil {
		t.Fatal(err)
	}
	nothing := func(context.Context) error { return nil }
	_, err = component.Call(t.Context(), &sidecar.ServiceToolEnv{
		Tainted: func() bool { return false }, Taint: nothing, MarkPrivate: nothing,
		MarkRead: func(context.Context, *sidecar.ServiceDefinition) error { return nil },
	}, []byte(`{"connection": "registry", "method": "POST", "path": "/v1/login", "body": {"password": "⟦ask:password:Registry⟧"}}`))
	if !errors.Is(err, sidecar.ErrHumanInputNotHere) {
		t.Fatalf("the component answered %v", err)
	}
	var told *McpError
	if err := mcpServiceError(err); !errors.As(err, &told) {
		t.Fatalf("the refusal is no tool error: %v", err)
	}
	if told.Code != McpCodeUnavailable || told.Retryable || !strings.Contains(told.Message, sidecar.ErrHumanInputNotHere.Error()) {
		t.Fatalf("the refusal answers %+v", told)
	}
}

// A call that is refused keeps no use of it: none of these is ever asked.
type testMcpServiceEntries struct {
	sidecar.ServiceEffectEntries
}

// A read under a limited_use definition is refused service_model to a session whose harness holds no run handle at
// the gateway: nothing read, nothing marked; under an any definition the answer comes back fenced, the run tainted.
func TestMcpServiceCallLimitedUseNeedsTheGateway(t *testing.T) {
	env, _, tools := newTestMcpServiceEnv(t, &sidecar.ServiceDefinition{ModelRule: sidecar.ServiceModelLimitedUse})
	arguments := map[string]any{"connection": "personal", "method": "GET", "path": "/calendar/v3/users/me/calendarList"}
	response := env.callTool(env.conn("2025-06-18"), "2025-06-18", sidecar.ServiceToolCall, arguments)
	if response.Error == nil || !strings.Contains(response.Error.Message, "service_model") || tools.readCount != 0 {
		t.Fatalf("a limited_use read without the gateway: %s %+v", response.Result, response.Error)
	}
	if marks, _ := env.network.runs.Marks(env.runId); slices.Contains(marks, sidecar.RunMarkLimitedUse) {
		t.Fatalf("a refused read marked the run: %v", marks)
	}

	anyEnv, _, anyTools := newTestMcpServiceEnv(t, &sidecar.ServiceDefinition{ModelRule: sidecar.ServiceModelAny})
	response = anyEnv.callTool(anyEnv.conn("2025-06-18"), "2025-06-18", sidecar.ServiceToolCall, arguments)
	envelope := testEnvelopeOf(t, response)
	out := &mcpServiceCallOut{}
	if err := json.Unmarshal(envelope.Data, out); err != nil {
		t.Fatal(err)
	}
	if out.Status != mcpServiceStatusAnswered || !strings.Contains(out.Text, McpUntrustedBegin) || envelope.Trust != McpTrustUntrusted ||
		anyTools.readCount != 1 || !anyEnv.network.runs.Tainted(anyEnv.runId) {
		t.Fatalf("an any read: %+v, %+v", out, envelope)
	}
}
