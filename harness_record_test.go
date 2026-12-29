//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A record a test reads back: every draft its writer took, the session journal's and the recorder's, in order, each
// given an entry id, a log, a seq and a commitment.
type harnessTestRecordLog struct {
	logId Id

	stateLock sync.Mutex
	drafts    []*RecordDraft
	refs      []*RecordEntryRef
}

func newHarnessTestRecordLog() *harnessTestRecordLog {
	return &harnessTestRecordLog{logId: NewId()}
}

func (self *harnessTestRecordLog) Append(draft *RecordDraft) ([]*RecordEntryRef, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	commitment := [sha256.Size]byte{}
	rand.Read(commitment[:])
	ref := &RecordEntryRef{LogId: self.logId, EntryId: NewId(), Seq: uint64(len(self.drafts) + 1), Commitment: commitment}
	self.drafts = append(self.drafts, draft)
	self.refs = append(self.refs, ref)
	return []*RecordEntryRef{ref}, nil
}

func (self *harnessTestRecordLog) Writer() RecordWriter {
	return self
}

func (self *harnessTestRecordLog) ReleaseRides() {
}

func (self *harnessTestRecordLog) SetRideInterval(interval time.Duration) {
}

// The drafts of kind, with their refs.
func (self *harnessTestRecordLog) ofKind(kind RecordKind) ([]*RecordDraft, []*RecordEntryRef) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	drafts, refs := []*RecordDraft{}, []*RecordEntryRef{}
	for i, draft := range self.drafts {
		if draft.Kind == kind {
			drafts = append(drafts, draft)
			refs = append(refs, self.refs[i])
		}
	}
	return drafts, refs
}

// The kinds of every draft, in order.
func (self *harnessTestRecordLog) kinds() []RecordKind {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	kinds := []RecordKind{}
	for _, draft := range self.drafts {
		kinds = append(kinds, draft.Kind)
	}
	return kinds
}

// A world whose Harness records through CTXH's real session journal and the recorder, on the test record.
type harnessRecordTestWorld struct {
	*harnessTestWorld
	record   *harnessTestRecordLog
	sessions *SessionJournal
	journal  *harnessSessionJournal
	recorder *harnessRecorder
}

func newHarnessRecordTestWorld(t *testing.T, router InferRouter, tools map[string]*HarnessToolSpec) *harnessRecordTestWorld {
	t.Helper()
	instance, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	store, err := instance.Store(&testNetworkId).Directory(sessionComponentName, sessionComponentName)
	if err != nil {
		t.Fatal(err)
	}
	record := newHarnessTestRecordLog()
	redactor, err := NewRedactor(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := NewSessionJournal(&SessionJournalArgs{Record: record, Store: store, Redactor: redactor,
		Settings: DefaultSessionSettings(), Ingest: DefaultSidecarSettings().Ingest})
	if err != nil {
		t.Fatal(err)
	}
	journal := newHarnessSessionJournal(func() (harnessSessionStore, error) { return sessions, nil })
	if router == nil {
		router = newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortHigh),
			testInferRemoteEntry("chutes", "kimi-3", ComputeLabelNone, InferEffortHigh))
	}
	recorder := newHarnessRecorder(&harnessRecorderArgs{
		Writer:   func() (RecordWriter, error) { return record, nil },
		Redactor: func() (*Redactor, error) { return redactor, nil },
		Runs:     runs,
		Version:  "test-1",
		Catalog:  router.Catalog,
	}, journal)
	scripted, _ := router.(*harnessScriptedRouter)
	world := newHarnessTestWorld(t, scripted, tools, &HarnessArgs{Router: router, Observer: journal.observe})
	// the world's run store is its own: the recorder reads the same one
	recorder.args.Runs = world.runs
	recorder.bind(world.harness)
	// the loop journals through the session journal, not the test journal
	world.harness.journal = journal
	return &harnessRecordTestWorld{harnessTestWorld: world, record: record, sessions: sessions, journal: journal, recorder: recorder}
}

// The policy link can close as a local call starts. The providers' signed policy, which only a remote model's
// check asks for, counts every read so the test also detects an unintended preflight.
type harnessTestLocalModelPolicy struct {
	InferPolicySource
	offline     atomic.Bool
	remoteReads atomic.Int32
}

func (self *harnessTestLocalModelPolicy) PolicyCurrent() (*ComputePolicy, error) {
	self.remoteReads.Add(1)
	return self.InferPolicySource.PolicyCurrent()
}

func (self *harnessTestLocalModelPolicy) ModelsKey(ctx context.Context) (*HarnessModelsKeyRead, error) {
	if self.offline.Load() {
		return nil, errors.New("the model-policy link closed")
	}
	return &HarnessModelsKeyRead{Key: &HarnessModelsKey{}}, nil
}

// The network's rules as this device last read them, which hold for its own models too.
func (self *harnessTestLocalModelPolicy) ComputeNetworkModels(ctx context.Context) (*ComputeNetworkModels, error) {
	return DefaultComputeNetworkModels(), nil
}

// Checks a bundled model through the real router and runs it through the
// Harness with a cold broker catalog. Once the engine has accepted the call it
// can finish offline, even if the current policy cannot be read for later calls.
func TestHarnessLocalCallSkipsRemoteCatalogAndRecords(t *testing.T) {
	ctx := t.Context()
	policy := &harnessTestLocalModelPolicy{}
	models := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
		policy.InferPolicySource = world.sources.Policy
		world.sources.Policy = policy
		world.sources.ModelsKey = policy
		world.sources.ComputeBlock = policy
	})
	// the broker lists a TEE model only under a current signed policy that covers it, as the signed fixture's does
	signed, err := testAttestVerify(t, "policy.json.sig", false)
	if err != nil {
		t.Fatal(err)
	}
	provider := signed.Provider("teetest")
	teeModel := testInferCatalogAnswerModel(provider.Id, "test-model-27b", protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE, "A1")
	answer := &protocol.InferCatalogAnswer{Version: 1, Models: []*protocol.InferCatalogModel{teeModel}}
	fetcher := &testInferCatalogFetcher{answers: []*protocol.InferCatalogAnswer{answer}}
	models.router.remoteCatalog = newTestInferRemoteCatalog(t, fetcher, signed, newTestInferCatalogClock(testAttestNow))
	models.engine.script = func(ctx context.Context, call *InferCall, emit InferEmit) error {
		policy.offline.Store(true)
		return testInferAnswer("A local answer.")(ctx, call, emit)
	}
	agentWorld := newHarnessRecordTestWorld(t, models.router, nil)
	var observedLocalCall atomic.Bool
	observe := agentWorld.harness.observer
	agentWorld.harness.observer = func(agentId Id, event *HarnessEvent) {
		if event.localModelCall {
			observedLocalCall.Store(true)
			if event.Clone().localModelCall {
				t.Error("a copied completion kept the recorder's local execution evidence")
			}
		}
		observe(agentId, event)
	}
	const alias = "local-gemma-4-e4b"
	const model = alias + "-off"
	if err := models.router.Check(ctx, testInferRequest(alias, "")); err != nil {
		t.Fatal(err)
	}
	agent := agentWorld.agent(t, &HarnessAgentSpec{Name: "offline", Model: alias})
	events := harnessCollect(t, agent)
	if err := agent.Prompt(ctx, "Answer on this phone.", nil); err != nil {
		t.Fatal(err)
	}
	for _, event := range events.until(t, HarnessEventAgentSettled) {
		if event.localModelCall {
			t.Error("a subscriber received the recorder's local execution evidence")
		}
	}
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	if !observedLocalCall.Load() {
		t.Error("the recorder's observer did not get local execution evidence")
	}
	refusal := testInferErrorOf(t, models.router.Check(ctx, testInferRequest(model, "")), InferErrorModelRefused)
	if refusal.Reason != string(ComputeModelRuleAllow) {
		t.Errorf("the next call did not check the current local allow policy: %+v", refusal)
	}
	if fetcher.fetches != 0 || policy.remoteReads.Load() != 0 || len(models.engine.called()) != 1 {
		t.Errorf("a local turn made %d broker catalog fetches, %d remote policy reads and %d engine calls",
			fetcher.fetches, policy.remoteReads.Load(), len(models.engine.called()))
	}
	calls, _ := agentWorld.record.ofKind(RecordKindModelCall)
	if len(calls) != 1 {
		t.Errorf("the finished local call was recorded %d times", len(calls))
	} else if body := harnessRecordBody(t, calls[0], &protocol.ModelCallBody{}); body.GetRoute() != RecordModelCallRouteLocal ||
		body.GetModel() != model || body.GetReportedMicroUsd() != 0 || body.GetContext() == nil || !body.GetContext().GetExact() {
		t.Errorf("the finished call lost its local provenance or context: %v", body)
	}
	policy.offline.Store(false)
	catalog, err := models.router.Catalog(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// listed, the broker's catalog read once; this world's checks run the local model policy, so it lists it unusable
	if testInferJoinedEntry(catalog.Entries(), provider.Id, teeModel.Model) == nil || fetcher.fetches != 1 {
		t.Errorf("the full catalog did not fetch the broker's model: %d fetches", fetcher.fetches)
	}
}

// The body of a draft, decoded into body.
func harnessRecordBody[T proto.Message](t *testing.T, draft *RecordDraft, body T) T {
	t.Helper()
	encoded, err := proto.Marshal(draft.Body)
	if err != nil {
		t.Fatal(err)
	}
	if err := proto.Unmarshal(encoded, body); err != nil {
		t.Fatal(err)
	}
	return body
}

// A prompt, a tool call and a reply: the record takes a stage-1 context before any model_call, a tool_call, one
// model_call a call, each after the session entries of its context and its response, and at the idle a coverage
// entry of source harness and a cost entry.
func TestHarnessRunRecordsContextToolCallModelCall(t *testing.T) {
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortHigh))
	tools := map[string]*HarnessToolSpec{"lookup": harnessLoopTool("lookup", "", HarnessToolTierRead,
		func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			return &HarnessToolResult{Text: "42", Trust: HarnessToolTrusted}, nil
		})}
	world := newHarnessRecordTestWorld(t, router, tools)
	router.script(harnessToolsCall([3]string{"call_1", "lookup", `{}`}), harnessTextCall("It is 42."))
	agent := world.agent(t, &HarnessAgentSpec{Name: "researcher"})
	log := harnessCollect(t, agent)
	if err := agent.Prompt(context.Background(), "What is the answer?", nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(context.Background()); err != nil {
		t.Fatal(err)
	}
	kinds := world.record.kinds()
	contextAt := slices.Index(kinds, RecordKindContext)
	modelCallAt := slices.Index(kinds, RecordKindModelCall)
	if contextAt < 0 || modelCallAt < 0 || modelCallAt < contextAt || !slices.Contains(kinds, RecordKindToolCall) ||
		!slices.Contains(kinds, RecordKindCoverage) || !slices.Contains(kinds, RecordKindCost) {
		t.Fatalf("the kinds: %v", kinds)
	}
	contexts, _ := world.record.ofKind(RecordKindContext)
	contextBody := harnessRecordBody(t, contexts[0], &protocol.ContextBody{})
	if contextBody.GetStage() != 1 || contextBody.GetHarness() != HarnessRunHarnessName || contextBody.GetHarnessVersion() != "test-1" ||
		contextBody.GetAgentLabel() != "researcher" || contextBody.GetModel() != harnessTestModel || contextBody.GetTitle() != "What is the answer?" {
		t.Fatalf("the context: %v", contextBody)
	}
	modelCalls, _ := world.record.ofKind(RecordKindModelCall)
	if len(modelCalls) != 2 {
		t.Fatalf("%d model calls", len(modelCalls))
	}
	sessionDrafts, sessionRefs := world.record.ofKind(RecordKindSessionEntry)
	for _, modelCall := range modelCalls {
		body := harnessRecordBody(t, modelCall, &protocol.ModelCallBody{})
		call := body.GetContext()
		if body.GetModel() != harnessTestModel || call == nil || call.GetRenderer() != SessionRendererHarness3 || len(call.GetRequestSha256()) != 32 ||
			!call.GetExact() || len(call.GetOutputNodeIds()) != 1 || *modelCall.RunId != agent.Run().Id() {
			t.Fatalf("a model_call: %v", body)
		}
		// its input and output nodes are journaled session entries, written before it
		found := 0
		for _, draft := range sessionDrafts {
			entry := harnessRecordBody(t, draft, &protocol.SessionEntryBody{})
			if string(entry.GetNodeId()) == string(call.GetInputNodeId()) || string(entry.GetNodeId()) == string(call.GetOutputNodeIds()[0]) {
				found += 1
			}
		}
		if found != 2 {
			t.Fatalf("a model_call names nodes the journal did not write: %d found", found)
		}
	}
	_ = sessionRefs
	coverages, _ := world.record.ofKind(RecordKindCoverage)
	coverage := harnessRecordBody(t, coverages[len(coverages)-1], &protocol.Coverage{})
	if !slices.Contains(coverage.GetSources(), RecordCoverageSourceHarness) || coverage.GetHarness() != HarnessRunHarnessName ||
		coverage.GetRulesVersion() != ScrubRulesVersion || coverage.GetFirstSeq() == 0 || coverage.GetLastSeq() < coverage.GetFirstSeq() {
		t.Fatalf("the coverage: %v", coverage)
	}
}

// Where no call keeps a signed receipt, a call's record still names the request id its remote path sent it under, by which
// its charge leads to the run (§6.8): a finished call's, and one whose stream broke before its usage. A subscriber never
// receives the id.
func TestHarnessRunRecordsTheRequestOfEachCall(t *testing.T) {
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortHigh))
	world := newHarnessRecordTestWorld(t, router, nil)
	world.harness.settings.RetryCount = 0
	finished, cut := NewId(), NewId()
	router.script(
		&harnessScriptedCall{events: []*InferEvent{{Kind: InferEventStart, requestId: finished}, {Kind: InferEventText, Text: "It is 42."},
			{Kind: InferEventUsage, Usage: &InferUsage{InputTokens: 10, OutputTokens: 2, requestId: finished}}, {Kind: InferEventEnd}}},
		&harnessScriptedCall{events: []*InferEvent{{Kind: InferEventStart, requestId: cut}, {Kind: InferEventText, Text: "It is"},
			{Kind: InferEventError, Error: &InferError{Code: InferErrorEngineFailed, Message: "the stream was cut"}}}})
	agent := world.agent(t, &HarnessAgentSpec{Name: "researcher"})
	if agent.(*harnessAgent).receiptJournal() != nil {
		t.Fatal("this router's calls keep signed receipts, so the test does not reach the record written without one")
	}
	log := harnessCollect(t, agent)
	for _, prompt := range []string{"What is the answer?", "And again?"} {
		if err := agent.Prompt(t.Context(), prompt, nil); err != nil {
			t.Fatal(err)
		}
		for _, event := range log.until(t, HarnessEventAgentSettled) {
			if event.callRequestId != (Id{}) {
				t.Errorf("a subscriber received the request id of a call with its %s event", event.Type)
			}
		}
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	named := []string{}
	modelCalls, _ := world.record.ofKind(RecordKindModelCall)
	for _, modelCall := range modelCalls {
		named = append(named, harnessRecordBody(t, modelCall, &protocol.ModelCallBody{}).GetRequestId())
	}
	if !slices.Equal(named, []string{finished.String(), cut.String()}) {
		t.Fatalf("the model_calls name %q, the calls went as %s and %s", named, finished, cut)
	}
}

// A call's record says no less than the time it took, also where the wall clock was set back while it ran, and keeps the
// times of a machine that slept meanwhile, which its count of elapsed time may leave out (PAR-5).
func TestHarnessRecordCallTimeOutlastsAClockSetBack(t *testing.T) {
	started := time.UnixMilli(1_700_000_000_123)
	for _, test := range []struct {
		wall, elapsed, want time.Duration
	}{
		{wall: 30 * time.Second, elapsed: 30 * time.Second, want: 30 * time.Second},
		{wall: 29975 * time.Millisecond, elapsed: 30 * time.Second, want: 30 * time.Second},
		{wall: -time.Hour, elapsed: 30 * time.Second, want: 30 * time.Second},
		{wall: 8 * time.Hour, elapsed: 30 * time.Second, want: 8 * time.Hour},
	} {
		ended := started.Add(test.wall)
		if took := ended.UnixMilli() - harnessRecordStartedMillis(started, ended, test.elapsed); took != test.want.Milliseconds() {
			t.Errorf("a call of %v, %v by the wall clock, is recorded with %d ms, want %v", test.elapsed, test.wall, took, test.want)
		}
	}
}

// A recorder's clock that a test sets by itself. The times carry both of the process's clocks, as time.Now's do.
type harnessRecordTestSetClock struct {
	RealClock
	now atomic.Pointer[time.Time]
}

func (self *harnessRecordTestSetClock) Now() time.Time {
	return *self.now.Load()
}

// PAR-5. The wall clock is set back by 25 ms while a tool runs for 30 s. The run's record holds the 30 s, at which the
// call becomes a job, and the call's end by the wall clock. It held 29.975 s, both times being the wall clock's.
func TestHarnessRunRecordsAToolCallOverAClockSetBack(t *testing.T) {
	const took, setBack = 30 * time.Second, 25 * time.Millisecond
	started := time.Now()
	ended := testClockSlept(t, started, took, -setBack)
	clock := &harnessRecordTestSetClock{}
	clock.now.Store(&started)
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortHigh))
	tools := map[string]*HarnessToolSpec{"lookup": harnessLoopTool("lookup", "", HarnessToolTierRead,
		func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			// the recorder has the call's start: the loop emits it, and the recorder reads it there, before the tool runs
			clock.now.Store(&ended)
			return &HarnessToolResult{Text: "42", Trust: HarnessToolTrusted}, nil
		})}
	world := newHarnessRecordTestWorld(t, router, tools)
	world.recorder.args.Clock = clock
	router.script(harnessToolsCall([3]string{"call_1", "lookup", `{}`}), harnessTextCall("It is 42."))
	agent := world.agent(t, &HarnessAgentSpec{Name: "researcher"})
	if err := agent.Prompt(t.Context(), "What is the answer?", nil); err != nil {
		t.Fatal(err)
	}
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	calls, _ := world.record.ofKind(RecordKindToolCall)
	if len(calls) != 1 {
		t.Fatalf("%d tool calls are recorded, not one", len(calls))
	}
	body := harnessRecordBody(t, calls[0], &protocol.ToolCallBody{})
	if recorded := body.GetEndedMillis() - body.GetStartedMillis(); recorded != took.Milliseconds() || body.GetEndedMillis() != ended.UnixMilli() {
		t.Fatalf("a call of %v, over a clock set back by %v, is recorded with %d ms, ended at %d, not %d", took, setBack, recorded, body.GetEndedMillis(), ended.UnixMilli())
	}
}

// A compaction's summary call is the run's own model_call (§24.4): its context is the path its instruction closes, as it
// was sent, it names no output, and the run's cost counts it.
func TestHarnessCompactionRecordsSummaryCall(t *testing.T) {
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortHigh))
	world := newHarnessRecordTestWorld(t, router, nil)
	router.script(harnessTextCall("Reserve the music room."), harnessTextCall("The room is reserved."), harnessTextCall("Start at three."))
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	harnessPromptIdle(t, agent, "Plan the rehearsal.")
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := agent.Compact(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	harnessPromptIdle(t, agent, "When should we start?")
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	requests := router.made()
	calls, _ := world.record.ofKind(RecordKindModelCall)
	if len(requests) != 3 || len(calls) != 3 {
		t.Fatalf("the record holds %d model calls of %d", len(calls), len(requests))
	}
	entries, _ := world.record.ofKind(RecordKindSessionEntry)
	for index, draft := range calls {
		body := harnessRecordBody(t, draft, &protocol.ModelCallBody{})
		call := body.GetContext()
		hash, err := SessionRequestSha256Of(requests[index])
		if err != nil {
			t.Fatal(err)
		}
		outputs := 1
		if index == 1 {
			outputs = 0
		}
		if !call.GetExact() || !bytes.Equal(call.GetRequestSha256(), hash[:]) || len(call.GetOutputNodeIds()) != outputs ||
			body.GetInputTokens() != 10 || *draft.RunId != agent.Run().Id() {
			t.Fatalf("model call %d: %v", index+1, body)
		}
		if index != 1 {
			continue
		}
		at := slices.IndexFunc(entries, func(entry *RecordDraft) bool {
			return bytes.Equal(harnessRecordBody(t, entry, &protocol.SessionEntryBody{}).GetNodeId(), call.GetInputNodeId())
		})
		if at < 0 || !bytes.Contains(harnessRecordBody(t, entries[at], &protocol.SessionEntryBody{}).GetItem(), []byte(harnessCompactionInstruction)) {
			t.Fatal("the summary's model_call does not end at its instruction")
		}
	}
	costs, _ := world.record.ofKind(RecordKindCost)
	cost := harnessRecordBody(t, costs[len(costs)-1], &protocol.RunCostBody{})
	if usage := cost.GetUsage(); len(usage) != 1 || usage[0].GetCalls() != 3 || usage[0].GetInputTokens() != 30 {
		t.Fatalf("the run's cost: %v", cost)
	}
}

// A tool call's tool_call has empty input and output, its action id the run's and the call's, and its header's content
// names the session entry that holds its result.
func TestHarnessToolCallNamesResultNode(t *testing.T) {
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortHigh))
	tools := map[string]*HarnessToolSpec{"lookup": harnessLoopTool("lookup", "", HarnessToolTierRead,
		func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			return &HarnessToolResult{Text: "the result text", Details: []byte(`{"rows":3}`), Trust: HarnessToolTrusted}, nil
		})}
	world := newHarnessRecordTestWorld(t, router, tools)
	router.script(harnessToolsCall([3]string{"call_7", "lookup", `{}`}), harnessTextCall("ok"))
	agent := world.agent(t, &HarnessAgentSpec{Name: "researcher"})
	log := harnessCollect(t, agent)
	if err := agent.Prompt(context.Background(), "look", nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	toolCalls, _ := world.record.ofKind(RecordKindToolCall)
	if len(toolCalls) != 1 {
		t.Fatalf("%d tool calls", len(toolCalls))
	}
	draft := toolCalls[0]
	body := harnessRecordBody(t, draft, &protocol.ToolCallBody{})
	actionId, _ := RecordToolActionId(agent.Run().Id(), "call_7")
	if body.GetToolName() != "lookup" || body.GetToolUseId() != "call_7" || len(body.GetInput()) != 0 || len(body.GetOutput()) != 0 ||
		string(draft.ActionId) != string(actionId[:]) || len(draft.Content) != 1 {
		t.Fatalf("the tool_call: %v, action %x, content %v", body, draft.ActionId, draft.Content)
	}
	sessionDrafts, sessionRefs := world.record.ofKind(RecordKindSessionEntry)
	for i, sessionDraft := range sessionDrafts {
		if sessionRefs[i].EntryId != draft.Content[0].EntryId {
			continue
		}
		entry := harnessRecordBody(t, sessionDraft, &protocol.SessionEntryBody{})
		if !strings.Contains(string(entry.GetItem()), "the result text") || !strings.Contains(string(entry.GetItem()), `"call_7"`) {
			t.Fatalf("the named entry holds %s", entry.GetItem())
		}
		return
	}
	t.Fatalf("the tool_call's content names no session entry")
}

// A model change writes a stage-2 context carrying the run's prompts, redacted.
func TestHarnessModelChangeWritesStageTwoWithPrompts(t *testing.T) {
	world := newHarnessRecordTestWorld(t, nil, nil)
	router := world.router
	router.script(harnessTextCall("first"), harnessTextCall("second"))
	agent := world.agent(t, &HarnessAgentSpec{Name: "switcher"})
	if err := agent.Prompt(context.Background(), "one", nil); err != nil {
		t.Fatal(err)
	}
	if err := agent.WaitForIdle(context.Background()); err != nil {
		t.Fatal(err)
	}
	<-router.called
	if err := agent.SetModel("chutes-kimi-3-high"); err != nil {
		t.Fatal(err)
	}
	harnessPromptIdle(t, agent, "two")
	<-router.called
	if err := agent.WaitForIdle(context.Background()); err != nil {
		t.Fatal(err)
	}
	contexts, _ := world.record.ofKind(RecordKindContext)
	if len(contexts) != 2 {
		t.Fatalf("%d contexts", len(contexts))
	}
	stage2 := harnessRecordBody(t, contexts[1], &protocol.ContextBody{})
	if stage2.GetStage() != 2 || stage2.GetModel() != "chutes-kimi-3-high" || !slices.Equal(stage2.GetPrompts(), []string{"one", "two"}) {
		t.Fatalf("the stage-2 context: %v", stage2)
	}
}

// The context entry of a model change holds the run's first 2 KiB of prompts, all the record's format takes, so a run of
// long prompts records its change of model as any does.
func TestHarnessModelChangeCutsLongPrompts(t *testing.T) {
	world := newHarnessRecordTestWorld(t, nil, nil)
	world.router.script(harnessTextCall("first"), harnessTextCall("second"), harnessTextCall("third"))
	agent := world.agent(t, &HarnessAgentSpec{Name: "switcher"})
	long := strings.Repeat("Count the blue boxes, größte first. ", 100)
	harnessPromptIdle(t, agent, "one")
	harnessPromptIdle(t, agent, long)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := agent.SetModel("chutes-kimi-3-high"); err != nil {
		t.Fatal(err)
	}
	harnessPromptIdle(t, agent, "three")
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	contexts, _ := world.record.ofKind(RecordKindContext)
	if len(contexts) != 2 {
		t.Fatalf("%d contexts", len(contexts))
	}
	changed := harnessRecordBody(t, contexts[1], &protocol.ContextBody{})
	if err := RecordBodyValidate(RecordKindContext, changed); err != nil {
		t.Fatalf("the record refuses the change of model: %v", err)
	}
	room := DefaultRecordBodySettings().ContextPromptByteCount - len("one")
	prompts := changed.GetPrompts()
	if changed.GetModel() != "chutes-kimi-3-high" || len(prompts) != 2 || prompts[0] != "one" || !strings.HasPrefix(long, prompts[1]) ||
		!utf8.ValidString(prompts[1]) || len(prompts[1]) < room-1 {
		t.Fatalf("the change of model holds %q", prompts)
	}
}

// A record that refuses the context entries while it is told to.
type harnessTestRefusingRecord struct {
	RecordWriter
	refuses atomic.Bool
}

// Refuses a context entry while the test says so.
func (self *harnessTestRefusingRecord) Append(draft *RecordDraft) ([]*RecordEntryRef, error) {
	if draft.Kind == RecordKindContext && self.refuses.Load() {
		return nil, ErrRecordDraftInvalid
	}
	return self.RecordWriter.Append(draft)
}

// A run's context entries hold each of its prompts once, however often its model changes, since its card joins what they
// hold. The prompts of an entry that the record refuses stand in the next one.
func TestHarnessModelChangesWriteEachPromptOnce(t *testing.T) {
	world := newHarnessRecordTestWorld(t, nil, nil)
	record := &harnessTestRefusingRecord{RecordWriter: world.record}
	world.recorder.args.Writer = func() (RecordWriter, error) { return record, nil }
	prompts := []string{"one", "two", "three", "four", "five"}
	for _, prompt := range prompts {
		world.router.script(harnessTextCall("answer " + prompt))
	}
	agent := world.agent(t, &HarnessAgentSpec{Name: "switcher"})
	models := []string{HarnessAgentModel(agent), "chutes-kimi-3-high"}
	for i, prompt := range prompts {
		// the change before the third prompt does not record
		record.refuses.Store(i == 2)
		if 0 < i {
			if err := agent.SetModel(models[i%2]); err != nil {
				t.Fatal(err)
			}
		}
		harnessPromptIdle(t, agent, prompt)
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	contexts, _ := world.record.ofKind(RecordKindContext)
	held := [][]string{}
	for _, draft := range contexts {
		held = append(held, harnessRecordBody(t, draft, &protocol.ContextBody{}).GetPrompts())
	}
	if len(held) != 4 || len(held[0]) != 0 || !slices.Equal(slices.Concat(held...), prompts) || len(held[2]) != 2 {
		t.Fatalf("the context entries hold %q", held)
	}
}

// A context entry names a model whose name is longer than the format's 64 bytes by its start.
func TestHarnessContextCutsALongModelName(t *testing.T) {
	entry := testInferRemoteEntry("chutes", "dolphin-mistral-24b-venice-edition-with-a-longer-context-window", ComputeLabelNone, InferEffortHigh)
	world := newHarnessRecordTestWorld(t, newHarnessScriptedRouter(t, entry), nil)
	world.router.script(harnessTextCall("first"))
	model := entry.Name(InferEffortHigh)
	agent := world.agent(t, &HarnessAgentSpec{Name: "namer", Model: model})
	harnessPromptIdle(t, agent, "one")
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	contexts, _ := world.record.ofKind(RecordKindContext)
	if len(contexts) != 1 {
		t.Fatalf("%d contexts", len(contexts))
	}
	body := harnessRecordBody(t, contexts[0], &protocol.ContextBody{})
	if err := RecordBodyValidate(RecordKindContext, body); err != nil {
		t.Fatalf("the record refuses the run's context: %v", err)
	}
	if held := body.GetModel(); held != model[:DefaultRecordBodySettings().ModelByteCount] {
		t.Fatalf("the run's context names %q", held)
	}
}

// A built-in's keep: false result, a web search's, is journaled as its stub: the session entry holds neither its text
// nor its details, and its call is not exact.
func TestHarnessWebSearchResultRecordedAsStub(t *testing.T) {
	const marker = "fixture-web-search-provider-result-marker"
	const resultText = "provider result text " + marker
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortHigh))
	search := &harnessTestTool{name: "web_search", execute: func(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
		return &HarnessToolResult{
			Text:    resultText,
			Details: []byte(`{"kind":"web_search","keep":false,"results":["` + marker + `"]}`),
			Trust:   HarnessToolUntrusted,
		}, nil
	}}
	world := newHarnessRecordTestWorld(t, router, map[string]*HarnessToolSpec{"web_search": harnessTestSpec(search, true, HarnessProfileLocal)})
	router.script(harnessToolsCall([3]string{"call_s", "web_search", `{"objective":"x"}`}), harnessTextCall("found"))
	agent := world.agent(t, &HarnessAgentSpec{Name: "searcher"})
	log := harnessCollect(t, agent)
	if err := agent.Prompt(context.Background(), "search", nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	sessionDrafts, _ := world.record.ofKind(RecordKindSessionEntry)
	stubbed := false
	for _, draft := range sessionDrafts {
		entry := harnessRecordBody(t, draft, &protocol.SessionEntryBody{})
		if strings.Contains(string(entry.GetItem()), marker) {
			t.Fatalf("a session entry keeps the search's results: %s", entry.GetItem())
		}
		if 0 < entry.GetStubs() {
			stubbed = true
		}
	}
	modelCalls, _ := world.record.ofKind(RecordKindModelCall)
	last := harnessRecordBody(t, modelCalls[len(modelCalls)-1], &protocol.ModelCallBody{})
	if !stubbed || last.GetContext().GetExact() {
		t.Fatalf("stubbed %t, the next call exact %t", stubbed, last.GetContext().GetExact())
	}
	// the model read the results all the same
	requests := router.made()
	if text := requests[len(requests)-1].Messages[len(requests[len(requests)-1].Messages)-1].Text(); !strings.Contains(text, resultText) {
		t.Fatalf("the model read %q", text)
	}
}

// Runs one call of a tool of tier whose details are too large for a session entry and hold no string to keep apart.
func testHarnessDetailsPastCap(t *testing.T, tier string) (world *harnessRecordTestWorld, router *harnessScriptedRouter, events []*HarnessEvent, details []byte) {
	t.Helper()
	days := []map[string]int64{}
	for day := range int64(1024) {
		days = append(days, map[string]int64{"amount_nano_usd": day, "count": day})
	}
	details, err := json.Marshal(map[string]any{"days": days})
	if err != nil {
		t.Fatal(err)
	}
	if limit := DefaultRecordBodySettings().SessionItemByteCount; len(details) <= limit {
		t.Fatalf("details of %d bytes fit an entry of %d", len(details), limit)
	}
	router = newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortHigh))
	lookup := &harnessTestTool{name: "lookup", tier: tier, execute: func(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
		return &HarnessToolResult{Text: "the result text", Details: details, Trust: HarnessToolTrusted}, nil
	}}
	world = newHarnessRecordTestWorld(t, router, map[string]*HarnessToolSpec{"lookup": harnessTestSpec(lookup, true, HarnessProfileLocal)})
	router.script(harnessToolsCall([3]string{"call_d", "lookup", `{}`}), harnessTextCall("found"))
	agent := world.agent(t, &HarnessAgentSpec{Name: "reader"})
	log := harnessCollect(t, agent)
	if err := agent.Prompt(context.Background(), "look", nil); err != nil {
		t.Fatal(err)
	}
	return world, router, log.until(t, HarnessEventAgentSettled), details
}

// A read whose details no session entry can hold does not end its run: the model reads the text, the screen gets the
// details, and the entry keeps the text alone (PAY-1's compute_spend, 30 days of figures).
func TestHarnessReadDetailsPastEntryCap(t *testing.T) {
	world, router, events, details := testHarnessDetailsPastCap(t, HarnessToolTierRead)
	var stop string
	if settled := events[len(events)-1]; !settled.Decode("stopReason", &stop) || stop != HarnessStopEnded {
		t.Fatalf("the run ended with %q", stop)
	}
	requests := router.made()
	messages := requests[len(requests)-1].Messages
	last := messages[len(messages)-1]
	// the turn's status follows the result as a part of its own
	if len(requests) != 2 || last.ToolCallId != "call_d" || len(last.Parts) == 0 || last.Parts[0].Text != "the result text" || strings.Contains(last.Text(), "amount_nano_usd") {
		t.Fatalf("after %d requests the model read %q of %q", len(requests), last.Text(), last.ToolCallId)
	}
	shown := false
	for _, event := range events {
		if message := event.Message(); event.Type == HarnessEventMessageEnd && message != nil && message.Role() == HarnessPiRoleToolResult {
			shown = bytes.Equal(message.Details(), details)
		}
	}
	if !shown {
		t.Fatal("the screen did not get the details")
	}
	kept := 0
	sessionDrafts, _ := world.record.ofKind(RecordKindSessionEntry)
	for _, draft := range sessionDrafts {
		item := string(harnessRecordBody(t, draft, &protocol.SessionEntryBody{}).GetItem())
		if !strings.Contains(item, "the result text") {
			continue
		}
		kept += 1
		if strings.Contains(item, "amount_nano_usd") {
			t.Fatalf("the entry holds the details: %s", item)
		}
	}
	if kept != 1 {
		t.Fatalf("%d entries hold the result", kept)
	}
}

// Another result's details may be a receipt the run reads back, so an entry that cannot hold them still ends the run.
func TestHarnessWriteDetailsPastEntryCapRefused(t *testing.T) {
	_, router, events, _ := testHarnessDetailsPastCap(t, HarnessToolTierWrite)
	var stop, message string
	settled := events[len(events)-1]
	settled.Decode("errorMessage", &message)
	if !settled.Decode("stopReason", &stop) || stop != HarnessStopError || !strings.Contains(message, "past its cap") || len(router.made()) != 1 {
		t.Fatalf("after %d requests the run ended with %q: %s", len(router.made()), stop, message)
	}
}

// A mail tool's result is journaled as its reference, its text in no session entry. The call before the read is exact,
// its request_sha256 the request sent's; the next call, which carried the text, is inexact, its request_sha256 of the
// request as recorded: the reference's content, naming the SHA-256 of the text the model read, in the text's place,
// which a rebuild reaches with no mailbox (§24.9; QD-1631, S-REACH-6).
func TestHarnessMailResultRecordedByReference(t *testing.T) {
	const textMarker = "fixture-mail-reference-message-content-marker"
	const resultText = "the words of a message " + textMarker
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortHigh))
	repoId := NewId()
	mail := &harnessTestTool{name: HarnessToolMailRead, execute: func(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
		return &HarnessToolResult{Text: resultText, Details: []byte(`{"kind":"mail_read","mail_reference":{"repo_id":"` +
			hex.EncodeToString(repoId[:]) + `","message_ids":["202612/a"],"start":0,"max_chars":16000,"sign_in_withheld":false}}`),
			Trust: HarnessToolUntrusted}, nil
	}}
	world := newHarnessRecordTestWorld(t, router, map[string]*HarnessToolSpec{HarnessToolMailRead: harnessTestSpec(mail, true, HarnessProfileLocal)})
	router.script(harnessToolsCall([3]string{"call_m", HarnessToolMailRead, `{"id":"202612/a"}`}), harnessTextCall("read"))
	agent := world.agent(t, &HarnessAgentSpec{Name: "reader"})
	log := harnessCollect(t, agent)
	if err := agent.Prompt(context.Background(), "read it", nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(context.Background()); err != nil {
		t.Fatal(err)
	}
	sessionDrafts, _ := world.record.ofKind(RecordKindSessionEntry)
	referenced := false
	for _, draft := range sessionDrafts {
		entry := harnessRecordBody(t, draft, &protocol.SessionEntryBody{})
		if strings.Contains(string(entry.GetItem()), textMarker) {
			t.Fatalf("a session entry keeps the message's text: %s", entry.GetItem())
		}
		referenced = referenced || strings.Contains(string(entry.GetItem()), `"mail_reference"`)
	}
	requests := router.made()
	last := requests[len(requests)-1]
	if text := last.Messages[len(last.Messages)-1].Text(); !referenced || !strings.Contains(text, resultText) {
		t.Fatalf("referenced %t, the model read %q", referenced, text)
	}
	modelCalls, _ := world.record.ofKind(RecordKindModelCall)
	if len(modelCalls) != 2 || len(requests) != 2 {
		t.Fatalf("%d model calls, %d requests", len(modelCalls), len(requests))
	}
	first := harnessRecordBody(t, modelCalls[0], &protocol.ModelCallBody{}).GetContext()
	sent, err := SessionRequestSha256Of(requests[0])
	if err != nil {
		t.Fatal(err)
	}
	if !first.GetExact() || !bytes.Equal(first.GetRequestSha256(), sent[:]) {
		t.Errorf("the call before the read: exact %t, request_sha256 %x, sent %x", first.GetExact(), first.GetRequestSha256(), sent)
	}
	second := harnessRecordBody(t, modelCalls[1], &protocol.ModelCallBody{}).GetContext()
	if sent, err = SessionRequestSha256Of(last); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(resultText))
	marker := "[mail reference: 1 messages, sha256 " + hex.EncodeToString(digest[:]) + "]"
	replaced := 0
	for _, message := range last.Messages {
		for _, part := range message.Parts {
			if part != nil && strings.Contains(part.Text, resultText) {
				part.Text = strings.ReplaceAll(part.Text, resultText, marker)
				replaced += 1
			}
		}
	}
	recorded, err := SessionRequestSha256Of(last)
	if err != nil {
		t.Fatal(err)
	}
	if second.GetExact() || replaced != 1 || bytes.Equal(second.GetRequestSha256(), sent[:]) || !bytes.Equal(second.GetRequestSha256(), recorded[:]) {
		t.Errorf("the call after the read: exact %t, %d texts replaced, request_sha256 %x, sent %x, recorded %x", second.GetExact(), replaced,
			second.GetRequestSha256(), sent, recorded)
	}
}

// Outside mail comes from its tool between markers of its own, which the render breaks inside the Harness's. The hash
// the record keeps is of those bytes, as the model read them (§24.9; SCOPE-3).
func TestHarnessOutsideMailHashIsOfTheBytesTheModelRead(t *testing.T) {
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortHigh))
	repoId := NewId()
	mail := &harnessTestTool{name: HarnessToolMailRead, execute: func(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
		return &HarnessToolResult{Text: HarnessUntrustedText("the person's mail", `{"text":"the words of a letter"}`), Details: []byte(`{"kind":"mail_read","mail_reference":{"repo_id":"` +
			hex.EncodeToString(repoId[:]) + `","message_ids":["202612/a"],"start":0,"max_chars":16000,"sign_in_withheld":false}}`),
			Trust: HarnessToolUntrusted}, nil
	}}
	world := newHarnessRecordTestWorld(t, router, map[string]*HarnessToolSpec{HarnessToolMailRead: harnessTestSpec(mail, true, HarnessProfileLocal)})
	router.script(harnessToolsCall([3]string{"call_m", HarnessToolMailRead, `{"id":"202612/a"}`}), harnessTextCall("read"))
	agent := world.agent(t, &HarnessAgentSpec{Name: "reader"})
	log := harnessCollect(t, agent)
	if err := agent.Prompt(context.Background(), "read it", nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(context.Background()); err != nil {
		t.Fatal(err)
	}
	requests := router.made()
	last := requests[len(requests)-1]
	read := last.Messages[len(last.Messages)-1].Parts[0].Text
	_, read, began := strings.Cut(read, ")\n")
	read, ended := strings.CutSuffix(read, "\n"+HarnessUntrustedEnd)
	if !began || !ended || !strings.Contains(read, "the words of a letter") {
		t.Fatalf("the model read the letter as %q", read)
	}
	digest := sha256.Sum256([]byte(read))
	hash := hex.EncodeToString(digest[:])
	sessionDrafts, _ := world.record.ofKind(RecordKindSessionEntry)
	if !slices.ContainsFunc(sessionDrafts, func(draft *RecordDraft) bool {
		return strings.Contains(string(harnessRecordBody(t, draft, &protocol.SessionEntryBody{}).GetItem()), `"text_sha256":"`+hash+`"`)
	}) {
		t.Errorf("no session entry holds the SHA-256 of what the model read, %s of %q", hash, read)
	}
}

// A prompt holding what reads as a secret is redacted before the context entry seals.
func TestHarnessRedactionBeforeSeal(t *testing.T) {
	world := newHarnessRecordTestWorld(t, nil, nil)
	world.router.script(harnessTextCall("ok"))
	agent := world.agent(t, &HarnessAgentSpec{Name: "careful"})
	secret := "AKIAZ3MSJV4WWNKWW5FG"
	if err := agent.Prompt(context.Background(), "use the key "+secret+" for the upload", nil); err != nil {
		t.Fatal(err)
	}
	if err := agent.WaitForIdle(context.Background()); err != nil {
		t.Fatal(err)
	}
	contexts, _ := world.record.ofKind(RecordKindContext)
	body := harnessRecordBody(t, contexts[0], &protocol.ContextBody{})
	encoded, _ := json.Marshal(body.GetTitle())
	if strings.Contains(string(encoded), secret) {
		t.Fatalf("the title keeps the secret: %s", encoded)
	}
	for _, draft := range world.record.drafts {
		encoded, err := proto.Marshal(draft.Body)
		if err == nil && draft.BodyContent != nil {
			// a session_blob's content rides beside its body (RecordDraft.BodyContent)
			var content []byte
			content, err = RecordStreamBytes(draft.BodyContent)
			encoded = append(encoded, content...)
		}
		if err == nil && strings.Contains(string(encoded), secret) {
			t.Fatalf("a %s entry keeps the secret", draft.Kind)
		}
	}
}

// The coverage entry names the harness source and the run's gaps, a missed write among them.
func TestHarnessCoverageNamesHarnessSource(t *testing.T) {
	world := newHarnessRecordTestWorld(t, nil, nil)
	world.router.script(harnessTextCall("ok"))
	agent := world.agent(t, &HarnessAgentSpec{Name: "covered"})
	if err := world.runs.AddGap(context.Background(), agent.Run().Id(), RecordCoverageGapDowntime); err != nil {
		t.Fatal(err)
	}
	if err := agent.Prompt(context.Background(), "go", nil); err != nil {
		t.Fatal(err)
	}
	if err := agent.WaitForIdle(context.Background()); err != nil {
		t.Fatal(err)
	}
	coverages, _ := world.record.ofKind(RecordKindCoverage)
	coverage := harnessRecordBody(t, coverages[len(coverages)-1], &protocol.Coverage{})
	if !slices.Equal(coverage.GetSources(), []string{RecordCoverageSourceHarness}) || !slices.Contains(coverage.GetGaps(), RecordCoverageGapDowntime) ||
		string(coverage.GetRunId()) != string(agent.Run().Id().Bytes()) {
		t.Fatalf("the coverage: %v", coverage)
	}
}
