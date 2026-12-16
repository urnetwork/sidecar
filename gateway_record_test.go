//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !windows

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// GW-M12-06 and GW-M13-02's tests: the gateway's calls recorded (DESIGN-COMPUTE §8.9, §24.8, §6.8; R-GW-6, D-GW-2,
// IC-19). The Responses and Messages fronts use the gateway's own recorder over CTXH's session recorder and a real
// session journal. The tests read the session entries and model_call from the drafts the test record took. Requests
// are shaped from what Codex and Claude Code send, and the router plays synthetic turns.

// The world's network as the gateway's recorder reads it: the front's network, with CTXH's session recorder and the
// test record's writer.
type testGatewayRecordNetwork struct {
	*testGatewayFrontNetwork
	record   *harnessTestRecordLog
	sessions *SessionGatewayRecorder
}

func (self *testGatewayRecordNetwork) SessionGatewayRecorder() (*SessionGatewayRecorder, error) {
	return self.sessions, nil
}

func (self *testGatewayRecordNetwork) GatewayRecordWriter() (RecordWriter, error) {
	return self.record, nil
}

// A binder that binds each call to the run its session header names, made at its first call, the world's binder
// answering the rest.
type testGatewaySessionBinder struct {
	*testGatewayBinder
	runs *RunStore

	sessionRunIds map[string]Id
}

func (self *testGatewaySessionBinder) BindRun(ctx context.Context, network GatewayRunNetwork, harness string, handle *GatewayRunHandle, sessionId string) (Id, error) {
	if runId, ok := self.sessionRunIds[sessionId]; ok {
		return runId, nil
	}
	run := &RunFile{RunId: NewId(), Harness: harness, SessionIds: []string{sessionId}}
	if err := self.runs.Create(ctx, run); err != nil {
		return Id{}, err
	}
	self.sessionRunIds[sessionId] = run.RunId
	return run.RunId, nil
}

// The front world recording through the gateway's own recorder.
type testGatewayRecordWorld struct {
	*testGatewayFrontWorld
	record   *harnessTestRecordLog
	sessions *SessionGatewayRecorder
	recorder *GatewayCallRecorder
	network  *testGatewayRecordNetwork
}

func newTestGatewayRecordNetwork(t *testing.T, front *testGatewayFrontNetwork, clock Clock) *testGatewayRecordNetwork {
	t.Helper()
	store := front.instance.Store(&testNetworkId)
	journalStore, err := store.Directory(sessionComponentName, sessionComponentName)
	if err != nil {
		t.Fatal(err)
	}
	indexStore, err := store.Directory(sessionGatewayComponentName, sessionComponentName)
	if err != nil {
		t.Fatal(err)
	}
	redactor, err := NewRedactor(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	record := newHarnessTestRecordLog()
	journal, err := NewSessionJournal(&SessionJournalArgs{Record: record, Store: journalStore, Redactor: redactor,
		Settings: DefaultSessionSettings(), Ingest: DefaultSidecarSettings().Ingest, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	runs := front.runs
	sessions, err := NewSessionGatewayRecorder(&SessionGatewayRecorderArgs{
		Journal: journal,
		Runs:    sessionGatewayRunStore{runs: runs},
		Store:   indexStore,
		Clock:   clock,
		Gap: func(runId Id, code string) {
			runs.AddGap(context.Background(), runId, code)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &testGatewayRecordNetwork{testGatewayFrontNetwork: front, record: record, sessions: sessions}
}

func newTestGatewayRecordWorld(t *testing.T) *testGatewayRecordWorld {
	t.Helper()
	world := newTestGatewayFrontWorld(t, nil)
	network := newTestGatewayRecordNetwork(t, world.front, world.clock)
	world.hosts.networks[0].Network = network
	world.caller.Network = network
	// the binder's run is a run of the store, so its taint and gaps write
	if err := network.runs.Create(context.Background(), &RunFile{RunId: world.binder.runId, Harness: "codex"}); err != nil {
		t.Fatal(err)
	}
	recorder := NewGatewayCallRecorder(&GatewayCallRecorderArgs{Hosts: world.hosts, Clock: world.clock})
	world.fronts.SetRecorder(recorder)
	return &testGatewayRecordWorld{testGatewayFrontWorld: world, record: network.record, sessions: network.sessions, recorder: recorder, network: network}
}

// The drafts of kind the record took so far.
func (self *testGatewayRecordWorld) drafts(kind RecordKind) []*RecordDraft {
	drafts, _ := self.record.ofKind(kind)
	return drafts
}

// The model_call bodies the record took, in order.
func (self *testGatewayRecordWorld) modelCalls() []*protocol.ModelCallBody {
	bodies := []*protocol.ModelCallBody{}
	for _, draft := range self.drafts(RecordKindModelCall) {
		bodies = append(bodies, harnessRecordBody(self.t, draft, &protocol.ModelCallBody{}))
	}
	return bodies
}

// What one streamed call answered: its response's id and output items, from response.completed.
type testGatewayRecordedAnswer struct {
	responseId string
	output     []json.RawMessage
	usage      map[string]any
}

// The response.completed of a stream, failing where there is none.
func testGatewayCompleted(t *testing.T, stream string) *testGatewayRecordedAnswer {
	t.Helper()
	for _, event := range testGatewayEvents(t, stream) {
		if event.name != "response.completed" {
			continue
		}
		encoded, _ := json.Marshal(event.data["response"])
		response := &struct {
			Id     string            `json:"id"`
			Output []json.RawMessage `json:"output"`
			Usage  map[string]any    `json:"usage"`
		}{}
		if err := json.Unmarshal(encoded, response); err != nil {
			t.Fatal(err)
		}
		return &testGatewayRecordedAnswer{responseId: response.Id, output: response.Output, usage: response.Usage}
	}
	t.Fatalf("no response.completed in %q", stream)
	return nil
}

// A Codex request carrying items whole, as its history: the base instructions as a developer message first, its shell
// tool, high effort, store false and encrypted reasoning asked for.
func testGatewayCodexHistoryBody(items []json.RawMessage) string {
	input := []string{`{"type":"message","role":"developer","content":[{"type":"input_text","text":"synthetic base instructions"}]}`}
	for _, item := range items {
		input = append(input, string(item))
	}
	members := []string{
		`"model":"chutes-kimi-k3-tee-high"`,
		`"input":[` + strings.Join(input, ",") + `]`,
		`"tools":[{"type":"function","name":"shell","description":"runs a command","strict":false,"parameters":{"type":"object","properties":{"command":{"type":"array","items":{"type":"string"}}},"required":["command"]}}]`,
		`"tool_choice":"auto"`,
		`"parallel_tool_calls":true`,
		`"reasoning":{"effort":"high","summary":"auto"}`,
		`"store":false`,
		`"stream":true`,
		`"include":["reasoning.encrypted_content"]`,
		`"prompt_cache_key":"synthetic-thread"`,
	}
	return "{" + strings.Join(members, ",") + "}"
}

// A user message item.
func testGatewayCodexUser(text string) json.RawMessage {
	encoded, _ := json.Marshal(map[string]any{"type": "message", "role": "user", "content": []any{map[string]any{"type": "input_text", "text": text}}})
	return encoded
}

// A function_call_output item answering callId.
func testGatewayCodexToolOutput(callId string, output string) json.RawMessage {
	encoded, _ := json.Marshal(map[string]any{"type": "function_call_output", "call_id": callId, "output": output})
	return encoded
}

// The call_id of each function_call item among items.
func testGatewayCallIds(t *testing.T, items []json.RawMessage) []string {
	t.Helper()
	callIds := []string{}
	for _, item := range items {
		decoded := &struct {
			Type   string `json:"type"`
			CallId string `json:"call_id"`
		}{}
		if err := json.Unmarshal(item, decoded); err != nil {
			t.Fatal(err)
		}
		if decoded.Type == "function_call" {
			callIds = append(callIds, decoded.CallId)
		}
	}
	return callIds
}

// A long Codex-shaped session through the gateway, M12a's exit: each turn sends the whole history back, its reasoning
// with the gateway's blob, its tool calls and their outputs, and each call journals only its new items, the history it
// carries found in the run by CTXH's chain matching; every call writes one model_call in the run, naming the response
// id its harness was given, its usage and the charge, its verified attestation and its place in the session tree.
func TestLongSessionRecordedIncrementally(t *testing.T) {
	world := newTestGatewayRecordWorld(t)
	headers := map[string]string{"Authorization": "Bearer " + world.token, "Session-Id": "codex-session-1"}
	history := []json.RawMessage{testGatewayCodexUser("list the files and fix the build")}
	turnCount := 8
	answers := []*testGatewayRecordedAnswer{}
	for turn := 0; turn < turnCount; turn += 1 {
		script := &testGatewayTurn{
			reasoning: []string{fmt.Sprintf("Turn %d's synthetic plan.", turn)},
			usage:     &InferUsage{InputTokens: uint64(1000 + 100*turn), OutputTokens: 40, ChargeNanoUsd: 2500},
			attest:    testInferAttestation(),
		}
		last := turn == turnCount-1
		if last {
			script.text = []string{"The synthetic build passes."}
		} else {
			script.tools = []*testGatewayToolCall{{id: fmt.Sprintf("call_%d", turn), name: "shell", deltas: []string{`{"command":["make","step-` + fmt.Sprint(turn) + `"]}`}}}
		}
		world.router.script(script)
		before := len(world.drafts(RecordKindSessionEntry))
		response := world.serve(gatewayResponsesFront{}, testGatewayCodexHistoryBody(history), headers)
		if response.Code != http.StatusOK {
			t.Fatalf("turn %d: %d %s", turn, response.Code, response.Body.String())
		}
		answer := testGatewayCompleted(t, response.Body.String())
		answers = append(answers, answer)
		added := len(world.drafts(RecordKindSessionEntry)) - before
		// the first call journals its system node and both input messages; each later one the tool's output alone
		// (the history it repeats is held), then its own reasoning and tool call or answer
		wantAdded := len(answer.output)
		if turn == 0 {
			wantAdded += 3
		} else {
			wantAdded += 1
		}
		if added != wantAdded {
			t.Errorf("turn %d journaled %d session entries, want %d: only its new items", turn, added, wantAdded)
		}
		history = append(history, answer.output...)
		for _, callId := range testGatewayCallIds(t, answer.output) {
			history = append(history, testGatewayCodexToolOutput(callId, "synthetic output of "+callId))
		}
	}
	calls := world.modelCalls()
	if len(calls) != turnCount {
		t.Fatalf("%d model_call entries for %d calls", len(calls), turnCount)
	}
	for i, call := range calls {
		if call.GetRequestId() != answers[i].responseId || call.GetModel() != "chutes-kimi-k3-tee-high" || call.GetProvider() != "chutes" ||
			call.GetRoute() != RecordModelCallRouteTee {
			t.Errorf("call %d: model_call %s %s %s %s, answer %s", i, call.GetRequestId(), call.GetModel(), call.GetProvider(), call.GetRoute(), answers[i].responseId)
		}
		if call.GetInputTokens() != uint64(1000+100*i) || call.GetOutputTokens() != 40 || call.GetReportedMicroUsd() != 3 {
			t.Errorf("call %d: usage %d %d %d", i, call.GetInputTokens(), call.GetOutputTokens(), call.GetReportedMicroUsd())
		}
		if !proto.Equal(call.GetAttestation(), testInferAttestation()) || call.GetPlatform().GetValue() != "chutes-tdx-7" ||
			call.GetPlatform().GetEvidence() != RecordModelEvidenceAttested {
			t.Errorf("call %d: attestation %v, platform %v", i, call.GetAttestation(), call.GetPlatform())
		}
		context := call.GetContext()
		if context == nil || len(context.GetInputNodeId()) != 16 || len(context.GetOutputNodeIds()) != len(answers[i].output) ||
			len(context.GetSystemNodeId()) != 16 || context.GetRenderer() != GatewayRendererResponses || len(context.GetRequestSha256()) != 32 {
			t.Errorf("call %d: context %v", i, context)
		}
		if 0 < i && !bytes.Equal(context.GetSystemNodeId(), calls[0].GetContext().GetSystemNodeId()) {
			t.Errorf("call %d: a system node of its own, though its instructions and tools did not change", i)
		}
	}
	for _, draft := range world.drafts(RecordKindModelCall) {
		if draft.Source != RecordSourceObserved || draft.RunId == nil || *draft.RunId != world.binder.runId ||
			draft.AgentId == nil || *draft.AgentId != world.grant.AgentId {
			t.Errorf("a model_call's draft: source %v, run %v, agent %v", draft.Source, draft.RunId, draft.AgentId)
		}
	}
	// the request ids the harness was given are the ones the index answers for a hook's model_call
	for _, answer := range answers {
		if seen, err := world.sessions.HookModelCall(context.Background(), "codex", world.binder.runId, answer.responseId); err != nil || !seen {
			t.Errorf("a hook's model_call for %s: seen %v, %v", answer.responseId, seen, err)
		}
	}
	if file, err := world.network.runs.Get(world.binder.runId); err != nil || 0 < len(file.Gaps) {
		t.Errorf("the run's gaps: %v, %v", file, err)
	}
}

func TestMessagesRecordedWithoutCacheControl(t *testing.T) {
	ctx := context.Background()
	settings := DefaultGatewaySettings()
	clock := newTestGatewayFrontClock()
	router := newTestGatewayRouter(t)
	network := newTestGatewayRecordNetwork(t, &testGatewayFrontNetwork{
		testGatewayNetwork: newTestGatewayNetwork(t, settings, clock),
		router:             router,
		key:                bytes.Repeat([]byte{0x5a}, gatewayKeyByteCount),
	}, clock)
	// Provision a grant in the memory-backed store for the in-process HTTP exchange.
	grant, _, err := network.grants.Make(ctx, &GatewayGrantArgs{
		Harness:    "claude-code",
		AgentLabel: "claude-code",
		AgentId:    NewId(),
	})
	if err != nil {
		t.Fatal(err)
	}
	handle := &GatewayRunHandle{Process: ProcessIdentity{Pid: 4343, StartMillis: 9}}
	token, _, err := network.grants.Mint(ctx, grant.GrantId, handle)
	if err != nil {
		t.Fatal(err)
	}
	runId := NewId()
	if err := network.runs.Create(ctx, &RunFile{RunId: runId, Harness: grant.Harness}); err != nil {
		t.Fatal(err)
	}
	hosts := &testGatewayHosts{networks: []GatewayHostedNetwork{{NetworkId: testNetworkId, Network: network}}}
	server := NewGatewayServer(&GatewayServerArgs{
		StateDirectory: t.TempDir(),
		Settings:       settings,
		Clock:          clock,
		Processes:      &testGatewayProcessTable{},
		Listen: func(transport string, address string) (net.Listener, error) {
			t.Errorf("in-process gateway tried to listen on %s %s", transport, address)
			return nil, errors.New("in-process gateway has no listener")
		},
	})
	t.Cleanup(server.Close)
	server.SetHosts(hosts)
	server.SetRunBinder(&testGatewayBinder{runId: runId, union: &GatewayRunUnion{}})
	server.MountFronts(&GatewayFrontsArgs{
		Recorder: NewGatewayCallRecorder(&GatewayCallRecorderArgs{Hosts: hosts, Clock: clock}),
		Random:   &testGatewayCounter{},
	})
	router.script(&testGatewayTurn{
		text:   []string{"The synthetic answer."},
		usage:  &InferUsage{InputTokens: 10, OutputTokens: 4},
		attest: testInferAttestation(),
	})
	request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/v1/messages?beta=true", strings.NewReader(testGatewayClaudeBody(true)))
	request.Header.Set("Anthropic-Version", "2023-06-01")
	request.Header.Set("X-Api-Key", token)
	request.Header.Set("X-Claude-Code-Session-Id", "claude-session-1")
	response := httptest.NewRecorder()
	server.mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("messages: %d %s", response.Code, response.Body.String())
	}
	events := testGatewayEvents(t, response.Body.String())
	if len(events) == 0 || events[0].name != "message_start" || events[len(events)-1].name != "message_stop" {
		t.Fatalf("incomplete Messages stream: %s", response.Body.String())
	}
	message, _ := events[0].data["message"].(map[string]any)
	requestId, _ := message["id"].(string)

	drafts, _ := network.record.ofKind(RecordKindModelCall)
	if len(drafts) != 1 {
		t.Fatalf("wrote %d model_call entries, want 1", len(drafts))
	}
	call := harnessRecordBody(t, drafts[0], &protocol.ModelCallBody{})
	if requestId == "" || call.GetRequestId() != requestId || drafts[0].RunId == nil || *drafts[0].RunId != runId {
		t.Errorf("model_call request %q in run %v, want %q in run %s", call.GetRequestId(), drafts[0].RunId, requestId, runId)
	}
	callContext := call.GetContext()
	if callContext.GetRenderer() != GatewayRendererMessages || len(callContext.GetSystemNodeId()) != 16 {
		t.Fatalf("model_call context: %v", callContext)
	}

	var systemItem, inputItem []byte
	entries, _ := network.record.ofKind(RecordKindSessionEntry)
	for _, draft := range entries {
		entry := harnessRecordBody(t, draft, &protocol.SessionEntryBody{})
		item := entry.GetItem()
		if bytes.Contains(item, []byte(`"cache_control"`)) {
			t.Errorf("cache_control in recorded item: %s", item)
		}
		switch {
		case bytes.Equal(entry.GetNodeId(), callContext.GetSystemNodeId()):
			systemItem = item
		case bytes.Equal(entry.GetNodeId(), callContext.GetInputNodeId()):
			inputItem = item
		}
	}
	wantSystem, err := CanonicalJson([]byte(`{
		"system": [{"type": "text", "text": "You are a synthetic coding agent."}],
		"tools": [{"name": "Bash", "description": "runs a command", "strict": true, "defer_loading": false,
			"input_schema": {"type": "object", "properties": {"command": {"type": "string"}}, "required": ["command"]}}]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(systemItem, wantSystem) {
		t.Errorf("system node: got %s, want %s", systemItem, wantSystem)
	}
	if !bytes.Contains(inputItem, []byte(`"text":"list the files"`)) {
		t.Errorf("input node: got %s, want the recorded user prompt", inputItem)
	}
}

// Two sessions of one grant sending the same bytes record into their own runs, sharing no node: each run journals the
// whole request, and each model_call names its own run.
func TestTwoSessionsRecordedInOwnRuns(t *testing.T) {
	world := newTestGatewayRecordWorld(t)
	binder := &testGatewaySessionBinder{testGatewayBinder: world.binder, runs: world.network.runs, sessionRunIds: map[string]Id{}}
	world.server.SetRunBinder(binder)
	body := testGatewayCodexHistoryBody([]json.RawMessage{testGatewayCodexUser("the same synthetic task")})
	sessionRunIds := []Id{}
	for _, session := range []string{"codex-session-a", "codex-session-b"} {
		world.router.script(&testGatewayTurn{text: []string{"Done."}, usage: &InferUsage{InputTokens: 10, OutputTokens: 2}, attest: testInferAttestation()})
		before := len(world.drafts(RecordKindSessionEntry))
		response := world.serve(gatewayResponsesFront{}, body, map[string]string{"Authorization": "Bearer " + world.token, "Session-Id": session})
		if response.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", session, response.Code, response.Body.String())
		}
		// the system node, two input messages and the answer, in the session's own run
		if added := len(world.drafts(RecordKindSessionEntry)) - before; added != 4 {
			t.Errorf("%s journaled %d entries, want 4: no node of the other session's taken", session, added)
		}
		sessionRunIds = append(sessionRunIds, binder.sessionRunIds[session])
	}
	if sessionRunIds[0] == sessionRunIds[1] {
		t.Fatal("two sessions bound one run")
	}
	entryRunIds := map[Id]int{}
	for _, draft := range world.drafts(RecordKindSessionEntry) {
		entryRunIds[*draft.RunId] += 1
	}
	if entryRunIds[sessionRunIds[0]] != 4 || entryRunIds[sessionRunIds[1]] != 4 {
		t.Errorf("entries by run: %v", entryRunIds)
	}
	drafts := world.drafts(RecordKindModelCall)
	if len(drafts) != 2 || *drafts[0].RunId != sessionRunIds[0] || *drafts[1].RunId != sessionRunIds[1] {
		t.Fatalf("model_calls: %d", len(drafts))
	}
	calls := world.modelCalls()
	if bytes.Equal(calls[0].GetContext().GetInputNodeId(), calls[1].GetContext().GetInputNodeId()) {
		t.Error("two sessions' calls share an input node")
	}
}

// An unbound token's call records into its grant's own run, tainted untrusted_data before anything of it is journaled,
// so every entry of it reads untrusted to continue, fork and record_query (D-CTXH-9, QD-1445).
func TestUnboundCallEntriesUntrusted(t *testing.T) {
	world := newTestGatewayRecordWorld(t)
	token, _, err := world.network.grants.Mint(context.Background(), world.grant.GrantId, nil)
	if err != nil {
		t.Fatal(err)
	}
	world.caller = world.callerOf(token)
	world.caller.Network = world.network
	world.router.script(&testGatewayTurn{text: []string{"Done."}, usage: &InferUsage{InputTokens: 10, OutputTokens: 2}, attest: testInferAttestation()})
	response := world.serve(gatewayResponsesFront{}, testGatewayCodexBody(true), map[string]string{"Authorization": "Bearer " + token})
	if response.Code != http.StatusOK {
		t.Fatalf("%d %s", response.Code, response.Body.String())
	}
	grant, err := world.network.grants.Grant(world.grant.GrantId)
	if err != nil || grant.UnboundRunId == nil {
		t.Fatalf("the grant's unbound run: %v, %v", grant, err)
	}
	runId := *grant.UnboundRunId
	if runId == world.binder.runId {
		t.Fatal("an unbound call bound the handle's run")
	}
	file, err := world.network.runs.Get(runId)
	if err != nil || !file.Tainted || !slices.Contains(file.TaintReasons, RunTaintUntrustedData) {
		t.Fatalf("the unbound run: %+v, %v", file, err)
	}
	entries := world.drafts(RecordKindSessionEntry)
	if len(entries) == 0 {
		t.Fatal("nothing journaled")
	}
	for _, draft := range entries {
		if *draft.RunId != runId {
			t.Errorf("an entry of run %s, not the unbound run's", draft.RunId)
		}
	}
	calls := world.drafts(RecordKindModelCall)
	if len(calls) != 1 || *calls[0].RunId != runId {
		t.Fatalf("model_calls: %d", len(calls))
	}
}

// What the run recorded never answers a call (D-GW-2): two calls with the same bytes, the first's answer delivered
// whole, both go upstream, the second answered by the model's second turn, though every item of its request is held
// and none is journaled again.
func TestNothingReadBackToAnswer(t *testing.T) {
	world := newTestGatewayRecordWorld(t)
	headers := map[string]string{"Authorization": "Bearer " + world.token, "Session-Id": "codex-session-1"}
	body := testGatewayCodexHistoryBody([]json.RawMessage{testGatewayCodexUser("say something synthetic")})
	world.router.script(
		&testGatewayTurn{text: []string{"The first answer."}, usage: &InferUsage{InputTokens: 10, OutputTokens: 3}, attest: testInferAttestation()},
		&testGatewayTurn{text: []string{"The second answer."}, usage: &InferUsage{InputTokens: 10, OutputTokens: 3}, attest: testInferAttestation()},
	)
	first := world.serve(gatewayResponsesFront{}, body, headers)
	before := len(world.drafts(RecordKindSessionEntry))
	second := world.serve(gatewayResponsesFront{}, body, headers)
	if first.Code != http.StatusOK || second.Code != http.StatusOK {
		t.Fatalf("%d %d", first.Code, second.Code)
	}
	if !strings.Contains(first.Body.String(), "The first answer.") || !strings.Contains(second.Body.String(), "The second answer.") ||
		strings.Contains(second.Body.String(), "The first answer.") {
		t.Errorf("the second call was answered with %q", second.Body.String())
	}
	if requests := world.router.inferred(); len(requests) != 2 {
		t.Errorf("%d calls went upstream, want 2", len(requests))
	}
	// only the second answer is new: its request's items were held, never read back to answer it
	if added := len(world.drafts(RecordKindSessionEntry)) - before; added != 1 {
		t.Errorf("the second call journaled %d entries, want its answer alone", added)
	}
	calls := world.modelCalls()
	if len(calls) != 2 || calls[0].GetRequestId() == calls[1].GetRequestId() ||
		!bytes.Equal(calls[0].GetContext().GetInputNodeId(), calls[1].GetContext().GetInputNodeId()) {
		t.Errorf("two calls on one context node, each its own model_call: %v", calls)
	}
}

// A failed call writes its model_call only where it reached a model: one refused at the router's dispatch writes none,
// its request's items journaled as what was asked; one that failed after its output began writes one with the usage it
// had.
func TestFailedCallModelCallOnlyWhenItRan(t *testing.T) {
	world := newTestGatewayRecordWorld(t)
	headers := map[string]string{"Authorization": "Bearer " + world.token, "Session-Id": "codex-session-1"}
	world.router.script(&testGatewayTurn{refuse: newInferError(InferErrorInsufficientQuota, "synthetic budget")})
	refused := world.serve(gatewayResponsesFront{}, testGatewayCodexBody(true), headers)
	if refused.Code == http.StatusOK {
		t.Fatalf("a refused call answered %d", refused.Code)
	}
	if calls := world.drafts(RecordKindModelCall); len(calls) != 0 {
		t.Fatalf("a call that never ran wrote %d model_calls", len(calls))
	}
	if entries := world.drafts(RecordKindSessionEntry); len(entries) == 0 {
		t.Fatal("the refused call's request was not journaled before it was sent (IC-19)")
	}
	// the attestation before the first token, as §6.4 sends it, then a failure after the first delta
	world.router.script(&testGatewayTurn{
		events: []*InferEvent{
			{Kind: InferEventAttestation, Attest: testInferAttestation()},
			{Kind: InferEventText, Text: "partial "},
			{Kind: InferEventText, Text: "answer"},
		},
		fail:      newInferError(InferErrorEngineFailed, "synthetic upstream failure"),
		failAfter: 1,
	})
	failed := world.serve(gatewayResponsesFront{}, testGatewayCodexBody(true, `"metadata":{"turn":"2"}`), headers)
	if !strings.Contains(failed.Body.String(), "response.failed") {
		t.Fatalf("no terminal failure: %q", failed.Body.String())
	}
	calls := world.modelCalls()
	if len(calls) != 1 || calls[0].GetAttestation() == nil || calls[0].GetInputTokens() != 0 {
		t.Fatalf("the failed call's model_call: %v", calls)
	}
}

// A completed TEE call the router gave no attestation, which §6.4 never does, is not recorded as verified: no
// model_call, and the run's missed_event gap.
func TestTeeCallWithoutAttestationIsAGap(t *testing.T) {
	world := newTestGatewayRecordWorld(t)
	world.router.script(&testGatewayTurn{text: []string{"Done."}, usage: &InferUsage{InputTokens: 10, OutputTokens: 2}})
	response := world.serve(gatewayResponsesFront{}, testGatewayCodexBody(true), map[string]string{"Authorization": "Bearer " + world.token})
	if response.Code != http.StatusOK {
		t.Fatalf("%d", response.Code)
	}
	if calls := world.drafts(RecordKindModelCall); len(calls) != 0 {
		t.Fatalf("%d model_calls for a TEE call with no attestation", len(calls))
	}
	file, err := world.network.runs.Get(world.binder.runId)
	if err != nil || !slices.ContainsFunc(file.Gaps, func(gap string) bool { return strings.HasPrefix(gap, RecordCoverageGapMissedEvent) }) {
		t.Fatalf("the run's gaps: %v, %v", file, err)
	}
}

// A direct call records its route and usage, no attestation, and an alias names the canonical name its effort ran at.
func TestDirectCallRecordsCanonicalName(t *testing.T) {
	world := newTestGatewayRecordWorld(t)
	world.router.script(&testGatewayTurn{text: []string{"Done."}, usage: &InferUsage{InputTokens: 12, OutputTokens: 3, ChargeNanoUsd: 1000}})
	body := strings.Replace(testGatewayCodexBody(true), `"model":"chutes-kimi-k3-tee-high"`, `"model":"engy-glm-5.2"`, 1)
	response := world.serve(gatewayResponsesFront{}, body, map[string]string{"Authorization": "Bearer " + world.token})
	if response.Code != http.StatusOK {
		t.Fatalf("%d %s", response.Code, response.Body.String())
	}
	calls := world.modelCalls()
	if len(calls) != 1 {
		t.Fatalf("%d model_calls", len(calls))
	}
	call := calls[0]
	if call.GetModel() != "engy-glm-5.2-high" || call.GetRoute() != RecordModelCallRouteDirect || call.GetAttestation() != nil ||
		call.GetInputTokens() != 12 || call.GetReportedMicroUsd() != 1 {
		t.Errorf("the direct call's model_call: %v", call)
	}
}

// A call a crash cut is recorded from what the kept file named: its model_call with its request id and no usage, no
// attestation and no context, and the run's downtime gap; a cut naming a network not hosted now is tried again later.
func TestCutCallRecordedWithDowntimeGap(t *testing.T) {
	world := newTestGatewayRecordWorld(t)
	binding := &GatewayBinding{RunId: world.binder.runId, AgentId: world.grant.AgentId, GrantId: world.grant.GrantId, Handle: world.handle.Key()}
	cut := &GatewayRecordCut{
		NetworkId:   testNetworkId,
		Harness:     "codex",
		Binding:     binding,
		Api:         SessionGatewayApiResponses,
		ResponseId:  "resp_cut_synthetic",
		Model:       "chutes-kimi-k3-tee",
		Reasoning:   "high",
		NodeIds:     []Id{NewId()},
		BeganMillis: world.clock.Now().UnixMilli(),
	}
	if err := world.recorder.Cut(context.Background(), cut); err != nil {
		t.Fatal(err)
	}
	calls := world.modelCalls()
	if len(calls) != 1 {
		t.Fatalf("%d model_calls", len(calls))
	}
	call := calls[0]
	if call.GetRequestId() != "resp_cut_synthetic" || call.GetModel() != "chutes-kimi-k3-tee-high" || call.GetRoute() != RecordModelCallRouteTee ||
		call.GetAttestation() != nil || call.GetPlatform() != nil || call.GetContext() != nil || call.GetInputTokens() != 0 ||
		call.GetStartedMillis() != cut.BeganMillis {
		t.Errorf("the cut call's model_call: %v", call)
	}
	file, err := world.network.runs.Get(world.binder.runId)
	if err != nil || !slices.ContainsFunc(file.Gaps, func(gap string) bool { return strings.HasPrefix(gap, RecordCoverageGapDowntime) }) {
		t.Fatalf("the run's gaps: %v, %v", file, err)
	}
	elsewhere := *cut
	elsewhere.NetworkId = NewId()
	if err := world.recorder.Cut(context.Background(), &elsewhere); !errors.Is(err, ErrGatewayRecordUnavailable) {
		t.Errorf("a cut of a network not hosted: %v", err)
	}
	if err := world.recorder.Cut(context.Background(), &GatewayRecordCut{NetworkId: testNetworkId}); err != nil {
		t.Errorf("a cut naming no run: %v", err)
	}
}

// A call whose model does not resolve for its record, or whose network gives no session recorder, is refused before it
// goes upstream (IC-19, R-GW-6).
func TestUnrecordableCallRefused(t *testing.T) {
	world := newTestGatewayRecordWorld(t)
	_, err := world.recorder.Begin(context.Background(), &GatewayRecordBegin{
		NetworkId: testNetworkId, Network: world.network, Harness: "codex",
		Binding: &GatewayBinding{RunId: world.binder.runId, GrantId: world.grant.GrantId}, Api: SessionGatewayApiResponses,
		Renderer: GatewayRendererResponses, Body: []byte(testGatewayCodexBody(true)), ResponseId: "resp_synthetic", Model: "nobody-nothing-high",
	})
	if !errors.Is(err, ErrGatewayRecordUnavailable) {
		t.Errorf("a model the catalog lacks: %v", err)
	}
	_, err = world.recorder.Begin(context.Background(), &GatewayRecordBegin{
		NetworkId: testNetworkId, Network: world.front, Harness: "codex",
		Binding: &GatewayBinding{RunId: world.binder.runId, GrantId: world.grant.GrantId}, Api: SessionGatewayApiResponses,
		Renderer: GatewayRendererResponses, Body: []byte(testGatewayCodexBody(true)), ResponseId: "resp_synthetic", Model: "chutes-kimi-k3-tee-high",
	})
	if !errors.Is(err, ErrGatewayRecordUnavailable) {
		t.Errorf("a network with no session recorder: %v", err)
	}
	if entries := world.drafts(RecordKindSessionEntry); len(entries) != 0 {
		t.Errorf("a refused Begin journaled %d entries", len(entries))
	}
}
