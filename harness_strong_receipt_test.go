//go:build !ios_extension && !sidecar_http && !js && !wasip1

// Exercises the native Strong prompt and its signed model-call association on synthetic sources.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Turns over the synthetic policy at the original request render, before the router opens it.
type testHarnessStrongRenderer struct {
	SessionRenderer
	// offered each live request until it answers that it took one
	afterRender func(*InferRequest) bool
}

// Renders normally and runs the one fixture action after the live request is available.
func (self *testHarnessStrongRenderer) Render(input *SessionRenderContext) (*InferRequest, error) {
	request, err := self.SessionRenderer.Render(input)
	if err == nil && self.afterRender != nil {
		after := self.afterRender
		self.afterRender = nil
		if !after(request) {
			self.afterRender = after
		}
	}
	return request, err
}

// Fails a single ordinary session index operation after the actual writer opens and signs the assistant.
type testHarnessStrongIndex struct {
	SidecarStore
	failPrefix string
	failed     string
}

// Leaves the original signed append durable while returning an index error to the normal caller.
func (self *testHarnessStrongIndex) Create(name string) (SidecarStoreWriter, error) {
	if self.failPrefix != "" && strings.HasPrefix(name, self.failPrefix) {
		self.failed, self.failPrefix = name, ""
		return nil, errors.New("synthetic assistant index failure")
	}
	return self.SidecarStore.Create(name)
}

// One independently verified entry and its opened body.
type testHarnessStrongRow struct {
	header *protocol.RecordHeader
	body   proto.Message
}

// Checks the original signed record chain and opens its committed bodies without using the Harness journal cache.
func testHarnessStrongRows(t *testing.T, store SidecarStore, world *testRecordBodyWorld, logId Id) []testHarnessStrongRow {
	t.Helper()
	pending, err := NewRecordChainStore(store, world.writerId).Pending(logId)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, entry := range pending {
			entry.Clear()
		}
	}()
	var previous [32]byte
	var rows []testHarnessStrongRow
	for i, entry := range pending {
		stored, signed, err := recordSignedHeader(entry.Signed)
		if err != nil {
			t.Fatal(err)
		}
		if err := bridge.VerifySigned(signed, RecordEntryPurpose, bridge.SignedType_SIGNED_RECORD_HEADER,
			bridge.SignedKeyAlgSigning, world.auth.publicKey); err != nil {
			t.Fatal(err)
		}
		header := stored.Header
		if !bytes.Equal(header.GetLogId(), logId.Bytes()) || !bytes.Equal(header.GetWriterSidecarId(), world.writerId.Bytes()) ||
			!bytes.Equal(signed.GetSignerId(), world.writerId.Bytes()) || !bytes.Equal(header.GetEntryId(), entry.EntryId.Bytes()) ||
			header.GetSeq() != uint64(i+1) || !bytes.Equal(header.GetPrevSha256(), previous[:]) || stored.LeafHash() != entry.Leaf {
			t.Fatalf("record %d lost its signed writer, destination or chain position", i+1)
		}
		previous = entry.Leaf
		encoded, err := RecordOpen(stored, entry.SealedBody, entry.Key, entry.Salt)
		if err != nil {
			t.Fatal(err)
		}
		body, ok := RecordKind(header.GetKind()).NewBody()
		if !ok {
			t.Fatalf("unexpected record kind %d", header.GetKind())
		}
		err = proto.Unmarshal(encoded, body)
		clear(encoded)
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, testHarnessStrongRow{header: header, body: body})
	}
	return rows
}

// The answer of the redacted output scenario: a synthetic key behind words the record keeps.
const (
	testHarnessStrongKeyText = "a synthetic key "
	testHarnessStrongKey     = "AKIAZ3MSJV4WWNKWW5FG"
)

// A non-native router still invokes the same Infer path but does not attach a native receipt.
type testHarnessStrongLegacyRouter struct{ InferRouter }

// Interposes a same-parent assistant append through the normal wrapper before forwarding the original assistant.
type testHarnessStrongSubstitution struct {
	harnessSessionStore
	otherAppend func(context.Context) error
}

// Invokes the genuine second append using the context the original operation made available to this store.
func (self *testHarnessStrongSubstitution) Journal(ctx context.Context, run *SessionRun, nodes ...*SessionNode) ([]*SessionJournaled, error) {
	if err := self.otherAppend(ctx); err != nil {
		return nil, err
	}
	return self.harnessSessionStore.Journal(ctx, run, nodes...)
}

// Exercises the real Prompt path through signed synthetic inference and the original native append.
func TestHarnessStrongRecordsOriginalTurnReceipt(t *testing.T) {
	for _, scenario := range []string{"admit the replacement", "keep the admitted selection", "replaced public messages",
		"measured effort", "changed leaf", "changed journal", "same parent substitution", "changed writer", "index failure after append", "redacted output", "spooled output",
		"partial", "canceled", "legacy"} {
		testHarnessStrongPrompt(t, scenario)
	}
}

// Runs one ordinary prompt with one source-side change and checks the signed outcome and independent accounting.
func testHarnessStrongPrompt(t *testing.T, scenario string) {
	t.Helper()
	t.Log(scenario)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	infer, policyA, _ := testInferHarnessStrengthCheck(t)
	policyB := testInferHarnessStrengthReplacement(t)
	if scenario == "measured effort" {
		// a bench's row that names the model's effort, whose calls the record keeps like any other's
		const pin = `"provider_model_id": "test/model-35b"`
		measured, err := testAttestVerifyDocument(t, testAttestPolicyEdit(t, pin,
			pin+`, "harness": "weak", "measured": true, "harness_settings": {"measured_on": "2026-12-14", "effort": "high"}`))
		if err != nil {
			t.Fatal(err)
		}
		policyA = measured
		infer.policy.setPolicy(policyA, nil)
	}
	host := &Sidecar{log: NewNoopLogger()}
	registration := newSidecarComputeRegistration(computeInferComponentName, func(_ *Sidecar) (*sidecarInfer, error) {
		return &sidecarInfer{router: infer.router}, nil
	}, nil)
	host.compute.Store(newSidecarComputeComponents(host, []*sidecarComputeRegistration{registration}))
	defer host.closeComputeComponents()

	instance, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	localStore := instance.Store(&testNetworkId)
	recordStore, err := localStore.Directory(recordComponentName, recordComponentName)
	if err != nil {
		t.Fatal(err)
	}
	sessionStore, err := localStore.Directory(sessionComponentName, sessionComponentName)
	if err != nil {
		t.Fatal(err)
	}
	ingest := DefaultSidecarSettings().Ingest
	spool, err := NewSpool(localStore, ingest)
	if err != nil {
		t.Fatal(err)
	}
	clock := newHarnessTestClock()
	world := newTestRecordBodyWorld()
	signingLocked := false
	record := world.recordWith(t, recordStore, func(args *SidecarRecordArgs) {
		args.Clock, args.Runs, args.Spool = clock, sessionGatewayRunStore{runs: runs}, spool
		sign := args.Sign
		args.Sign = func(purpose string, kind bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
			if signingLocked {
				return nil, ErrSidecarStoreLocked
			}
			return sign(purpose, kind, body, agentId)
		}
	})
	index := &testHarnessStrongIndex{SidecarStore: sessionStore}
	sessionArgs := &SessionJournalArgs{Record: record, Store: index, Redactor: spool.Redactor(), Clock: clock, Ingest: ingest}
	sessions, err := NewSessionJournal(sessionArgs)
	if err != nil {
		t.Fatal(err)
	}
	var otherSessions *SessionJournal
	if scenario == "changed journal" {
		otherSessions, err = NewSessionJournal(sessionArgs)
		if err != nil {
			t.Fatal(err)
		}
	}
	var currentSessions harnessSessionStore = sessions
	journal := newHarnessSessionJournal(func() (harnessSessionStore, error) { return currentSessions, nil })
	activeWriter := record.Writer()
	var otherRecordStore SidecarStore
	var otherWriter RecordWriter
	if scenario == "changed writer" {
		otherRecordStore, err = localStore.Directory("other-strong-record", "other-strong-record")
		if err != nil {
			t.Fatal(err)
		}
		otherWriter = world.record(t, otherRecordStore).Writer()
	}
	catalogReads := 0
	recorder := newHarnessRecorder(&harnessRecorderArgs{
		Writer: func() (RecordWriter, error) { return activeWriter, nil },
		Runs:   runs,
		Clock:  clock,
		Catalog: func(ctx context.Context) (*InferCatalog, error) {
			catalogReads++
			return infer.router.Catalog(ctx)
		},
	}, journal)

	var framedRequest, laterRequest *InferRequest
	renderer := &testHarnessStrongRenderer{SessionRenderer: journal.renderer, afterRender: func(request *InferRequest) bool {
		// the turn's request ends with the prompt; the situation note's sizing renders the context before it
		// (harness_situation_prompt.go)
		if count := len(request.Messages); count == 0 || request.Messages[count-1].Text() != testHarnessResponsePrompt {
			return false
		}
		framedRequest = request
		if scenario == "admit the replacement" {
			infer.policy.setPolicy(policyB, nil)
		}
		return true
	}}
	journal.renderer = renderer
	budgetId := NewId()
	var agent *harnessAgent
	var started, ended, attempts int
	var receiptAvailable bool
	var observerErr error
	var assistantEndSeq uint64
	var originalStartedAt time.Time
	var originalEnd, earlyClone *HarnessEvent
	var recordedDispatch inferDispatchedCall
	var stop string
	startedReply := make(chan struct{}, 1)
	releaseReply := make(chan struct{})
	replaying := false
	observe := func(id Id, event *HarnessEvent) {
		if replaying {
			journal.observe(id, event)
			return
		}
		message := event.Message()
		if scenario == "replaced public messages" && event.turnReceipt != nil {
			switch event.Type {
			case HarnessEventMessageStart:
				observerErr = event.SetField("message", NewHarnessPiUserMessage("public observer fixture", nil, clock.Now().UnixMilli()))
			case HarnessEventMessageEnd:
				observerErr = event.SetField("message", nil)
			}
		}
		if message != nil && message.Role() == HarnessPiRoleAssistant && event.Type == HarnessEventMessageEnd {
			ended++
			assistantEndSeq = event.Seq
			if owned := event.turnReceipt; owned != nil {
				attempts++
				receiptAvailable = owned.output != nil
				recordedDispatch = owned.dispatched
				originalEnd, earlyClone = event, event.Clone()
				if earlyClone.turnReceipt != nil || !earlyClone.turnReceiptHandled {
					observerErr = errors.New("the public clone retained private receipt state")
				}
			}
			if scenario == "changed writer" {
				activeWriter = otherWriter
			}
			if scenario == "keep the admitted selection" {
				message.object.set(harnessResponseUsageMember, &harnessResponseUsage{Call: &InferUsage{InputTokens: 127, ChargeNanoUsd: 98765}})
				if err := event.SetField("message", message); err != nil {
					observerErr = err
				}
			}
		}
		journal.observe(id, event)
		activeWriter = record.Writer()
		if event.turnReceipt != nil {
			observerErr = errors.New("the native observer did not take the private receipt before publish")
		}
		if message != nil && message.Role() == HarnessPiRoleAssistant && event.Type == HarnessEventMessageStart &&
			message.Model() == testHarnessResponseModel {
			started++
			originalStartedAt = clock.Now()
			switch scenario {
			case "keep the admitted selection":
				infer.policy.setPolicy(policyB, nil)
				agentId := agent.Id()
				laterRequest, observerErr = journal.Render(ctx, &HarnessRenderArgs{RunId: agent.run.Id(), AgentId: &agentId,
					InputNodeId: agent.leafNodeId, SystemNodeId: agent.systemNodeId, Model: testHarnessResponseModel,
					MaxOutput: 71, Budget: &InferBudgetRef{Kind: InferBudgetHarness, Id: budgetId}})
			case "changed leaf":
				_, observerErr = agent.journalMessage(ctx, NewHarnessPiUserMessage("a new live leaf", nil, clock.Now().UnixMilli()), false, "")
			case "changed journal":
				currentSessions = otherSessions
			case "same parent substitution":
				store := &testHarnessStrongSubstitution{harnessSessionStore: sessions}
				store.otherAppend = func(ctx context.Context) error {
					currentSessions = sessions
					defer func() { currentSessions = store }()
					message := NewHarnessPiAssistantMessage(&HarnessPiAssistant{Model: testHarnessResponseModel,
						Content: []*HarnessPiBlock{NewHarnessPiTextBlock("a different assistant on the same parent")}})
					entry := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), agent.leafNodeId, clock.Now(), message)
					return journal.Journal(ctx, &HarnessJournalNode{RunId: agent.run.Id(), AgentId: agent.Id(), Entry: entry})
				}
				currentSessions = store
			case "index failure after append":
				index.failPrefix = sessionJournalRunDirectory(agent.run.Id()) + sessionJournalNodePrefix
			case "spooled output":
				signingLocked = true
			}
		}
		if event.Type == HarnessEventMessageUpdate && (scenario == "canceled" || scenario == "keep the admitted selection") {
			select {
			case startedReply <- struct{}{}:
			default:
			}
		}
		if event.Type == HarnessEventAgentSettled {
			event.Decode("stopReason", &stop)
		}
	}
	var router InferRouter = &harnessSidecarRouter{sidecar: host}
	if scenario == "legacy" {
		router = &testHarnessStrongLegacyRouter{InferRouter: router}
	}
	settings := DefaultHarnessSettings()
	settings.RetryCount = 0
	harness, err := NewHarness(&HarnessArgs{Settings: settings, Router: router, Journal: journal, Observer: observe,
		Runs: runs, Skill: &harnessTestSkill{text: "Answer briefly."}, Clock: clock, WorkspaceParent: t.TempDir(),
		Tools: map[string]*HarnessToolSpec{}, TurnHooks: map[string]HarnessTurnHook{}})
	if err != nil {
		t.Fatal(err)
	}
	defer harness.Close()
	recorder.bind(harness)
	startedAgent, err := harness.NewAgent(ctx, &HarnessAgentSpec{Model: testHarnessResponseModel, Budget: &HarnessBudget{Id: budgetId}})
	if err != nil {
		t.Fatal(err)
	}
	agent = startedAgent.(*harnessAgent)
	infer.direct.script = func(ctx context.Context, _ *InferCall, emit InferEmit) error {
		answer := "an ordinary Strong response"
		if scenario == "redacted output" {
			answer = testHarnessStrongKeyText + testHarnessStrongKey
		}
		emit(&InferEvent{Kind: InferEventStart})
		emit(&InferEvent{Kind: InferEventUsage, Usage: &InferUsage{InputTokens: 12, OutputTokens: 7, CachedTokens: 3, ChargeNanoUsd: 4250}})
		emit(&InferEvent{Kind: InferEventText, Text: answer})
		switch scenario {
		case "partial":
			return newInferError(InferErrorEngineFailed, "synthetic failure after output")
		case "canceled":
			<-ctx.Done()
			return ctx.Err()
		case "keep the admitted selection":
			select {
			case <-releaseReply:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	}
	if err := agent.Prompt(ctx, testHarnessResponsePrompt, nil); err != nil {
		t.Fatal(err)
	}
	switch scenario {
	case "canceled":
		select {
		case <-startedReply:
			agent.Abort()
		case <-ctx.Done():
			t.Fatal("the actual response did not start")
		}
	case "keep the admitted selection":
		select {
		case <-startedReply:
		case <-ctx.Done():
			t.Fatal("the actual response did not start")
		}
		clock.Advance(23 * time.Second)
		other := NewHarnessPiAssistantMessage(&HarnessPiAssistant{Model: "fixture-other-assistant"})
		if err := harness.Emit(agent.Id(), NewHarnessMessageStartEvent(other)); err != nil {
			t.Fatal(err)
		}
		clock.Advance(9 * time.Second)
		close(releaseReply)
	}
	if err := agent.WaitForIdle(ctx); err != nil || observerErr != nil {
		t.Fatalf("the ordinary prompt did not settle cleanly: %v / %v", err, observerErr)
	}
	calls := infer.direct.called()
	expectedPolicy, expectedPin := policyA, "test/model-35b"
	// the request framed before the replacement is never sent: the turn builds its context once more on the
	// replacement's pin, keeping the same strength (harness_strength_dispatch.go)
	sendsFramed := true
	if scenario == "admit the replacement" {
		expectedPolicy, expectedPin, sendsFramed = policyB, "test/repinned-model", false
	}
	if len(calls) != 1 || infer.dispatched() != 1 || infer.budgets.asked != 1 ||
		calls[0].Policy != expectedPolicy || calls[0].Entry.Remote.ProviderModelId != expectedPin ||
		!testHarnessStrongAttempt(calls[0].Request, framedRequest, sendsFramed, scenario == "legacy") || agent.runCharge() != 4250 || started != 1 {
		t.Fatal("the prompt changed its original request, actual admission, usage or stream")
	}

	if scenario == "keep the admitted selection" || scenario == "changed leaf" {
		if originalEnd == nil || earlyClone == nil {
			t.Fatal("there was no original handled end to repeat")
		}
		replaying = true
		for _, event := range []*HarnessEvent{originalEnd, originalEnd.Clone(), earlyClone} {
			if event.turnReceipt != nil || !event.turnReceiptHandled {
				t.Fatal("an in-process replay had no private handled disposition")
			}
			if err := harness.Emit(agent.Id(), event); err != nil {
				t.Fatal(err)
			}
		}
	}
	if run := recorder.runs[agent.run.Id()]; run == nil || len(run.cost.Usage) != 1 ||
		run.cost.Usage[0].Calls != 1 || run.cost.Usage[0].InputTokens != 12 || run.cost.Usage[0].ReportedMicroUsd != 5 {
		t.Fatal("the actual cost was lost or counted twice")
	}

	rows := testHarnessStrongRows(t, recordStore, world, world.auth.logId)
	var system, input, output, call, substituted testHarnessStrongRow
	costRows := 0
	runId, agentId := agent.run.Id(), agent.Id()
	for _, row := range rows {
		if !bytes.Equal(row.header.GetRunId(), runId.Bytes()) || !bytes.Equal(row.header.GetAgentId(), agentId.Bytes()) {
			t.Fatal("a signed row lost its original scope")
		}
		switch body := row.body.(type) {
		case *protocol.SessionEntryBody:
			pi := &HarnessPiEntry{}
			if err := json.Unmarshal(body.GetItem(), pi); err != nil {
				t.Fatal(err)
			}
			if message := pi.Message(); message != nil {
				switch message.Role() {
				case HarnessPiRoleSystem:
					system = row
				case HarnessPiRoleUser:
					if message.Text() == testHarnessResponsePrompt {
						input = row
					}
				case HarnessPiRoleAssistant:
					if message.Text() == "a different assistant on the same parent" && scenario == "same parent substitution" {
						if substituted.body != nil {
							t.Fatal("the different assistant appended twice")
						}
						substituted = row
						continue
					}
					if output.body != nil {
						t.Fatal("the assistant appended more than once")
					}
					output = row
				}
			}
		case *protocol.ModelCallBody:
			if call.body != nil {
				t.Fatal("more than one model_call recorded")
			}
			call = row
		case *protocol.RunCostBody:
			costRows++
			if len(body.GetUsage()) != 1 || body.GetUsage()[0].GetCalls() != 1 ||
				body.GetUsage()[0].GetReportedMicroUsd() != 5 {
				t.Fatal("the signed aggregate lost the actual usage")
			}
		}
	}
	if input.body == nil || system.body == nil {
		t.Fatal("the original signed prompt or system is missing")
	}
	if scenario != "spooled output" && costRows != 1 {
		t.Fatalf("expected one signed cost aggregate, got %d", costRows)
	}
	if scenario == "same parent substitution" {
		actual, actualOK := output.body.(*protocol.SessionEntryBody)
		other, otherOK := substituted.body.(*protocol.SessionEntryBody)
		if !actualOK || !otherOK || !bytes.Equal(actual.GetParentNodeId(), other.GetParentNodeId()) ||
			bytes.Equal(actual.GetNodeId(), other.GetNodeId()) || output.header.GetSeq() <= substituted.header.GetSeq() {
			t.Fatal("the control did not sign the other assistant before the one actual output")
		}
	}
	wantEnd, wantStop := 1, HarnessStopEnded
	switch scenario {
	case "index failure after append":
		wantEnd, wantStop = 0, HarnessStopError
		if index.failed == "" || output.body == nil {
			t.Fatal("the fault did not occur after the original signed append")
		}
	case "partial":
		wantStop = HarnessStopError
	case "canceled":
		wantStop = HarnessStopAborted
	case "spooled output":
		if output.body != nil || spool.ByteCount() == 0 {
			t.Fatal("the original assistant did not wait unsealed")
		}
	}
	if ended != wantEnd || stop != wantStop || (ended != 0 && assistantEndSeq == 0) {
		t.Fatalf("unexpected ordinary completion: %d assistant ends, %q", ended, stop)
	}
	wantReceipt := scenario == "admit the replacement" || scenario == "keep the admitted selection" || scenario == "replaced public messages" ||
		scenario == "measured effort" || scenario == "redacted output" ||
		// a call that failed or was stopped after output is signed too, over what had come by then (§6.8)
		scenario == "partial" || scenario == "canceled"
	wantCall := wantReceipt || scenario == "legacy"
	wantCatalogReads, wantAttempts := 0, wantEnd
	if scenario == "legacy" {
		wantCatalogReads, wantAttempts = 1, 0
	}
	if (call.body != nil) != wantCall || catalogReads != wantCatalogReads ||
		attempts != wantAttempts || receiptAvailable != (wantReceipt || scenario == "changed writer") {
		t.Fatalf("model call %t, catalog reads %d, source attempts %d, scoped output %t",
			call.body != nil, catalogReads, attempts, receiptAvailable)
	}
	if otherRecordStore != nil && len(testHarnessStrongRows(t, otherRecordStore, world, world.auth.logId)) != 0 {
		t.Fatal("the receipt used a different writer")
	}
	if wantCall {
		validateHarnessStrongCall(t, calls[0].Request, laterRequest, system, input, output, call, runId, agentId, budgetId, scenario == "redacted output")
	}
	if missed := testHarnessReceiptMissedEvents(t, runs, runId); (wantReceipt || scenario == "spooled output") && missed != 0 {
		t.Fatalf("a signed call left its run %d missed events", missed)
	}
	if scenario == "spooled output" {
		// the call waits behind its answer, and both are signed once the keys are back
		if err := recorder.wait(ctx, runId); err != nil {
			t.Fatal(err)
		}
		signingLocked = false
		if err := record.DrainSpool(ctx); err != nil {
			t.Fatal(err)
		}
		callCount, answerNodeId := 0, []byte(nil)
		for _, row := range testHarnessStrongRows(t, recordStore, world, world.auth.logId) {
			switch body := row.body.(type) {
			case *protocol.SessionEntryBody:
				if bytes.Contains(body.GetItem(), []byte("an ordinary Strong response")) {
					answerNodeId = body.GetNodeId()
				}
			case *protocol.ModelCallBody:
				callCount += 1
				if names := body.GetContext().GetOutputNodeIds(); len(names) != 1 || answerNodeId == nil || !bytes.Equal(names[0], answerNodeId) ||
					!bytes.Equal(body.GetContext().GetInputNodeId(), input.body.(*protocol.SessionEntryBody).GetNodeId()) {
					t.Fatal("the call is not of the prompt and of the answer signed before it")
				}
			}
		}
		if callCount != 1 || spool.ByteCount() != 0 {
			t.Fatalf("%d calls are signed after the wait, and %d bytes still wait", callCount, spool.ByteCount())
		}
	}
	if scenario == "partial" || scenario == "canceled" {
		pi := &HarnessPiEntry{}
		if err := json.Unmarshal(output.body.(*protocol.SessionEntryBody).GetItem(), pi); err != nil {
			t.Fatal(err)
		}
		want := map[string]string{"partial": HarnessPiStopError, "canceled": HarnessPiStopAborted}[scenario]
		if reason := pi.Message().StopReason(); reason != want {
			t.Fatalf("the output of a call that did not finish ends %q, want %q", reason, want)
		}
	}
	if wantReceipt {
		admitted := calls[0]
		actualHash, err := SessionRequestSha256Of(admitted.Request)
		if err != nil || !recordedDispatch.requestHashed || recordedDispatch.requestSha256 != actualHash ||
			recordedDispatch.name != admitted.Name || recordedDispatch.entry == nil || recordedDispatch.entry == admitted.Entry ||
			recordedDispatch.entry.Remote.ProviderModelId != admitted.Entry.Remote.ProviderModelId ||
			recordedDispatch.entry.policyModel != admitted.Entry.policyModel {
			t.Fatal("the private receipt did not retain the actual detached provider selection and submitted request")
		}
	}
	if scenario == "keep the admitted selection" {
		body := call.body.(*protocol.ModelCallBody)
		if laterRequest == nil || body.GetStartedMillis() != originalStartedAt.UnixMilli() || body.GetDurationMillis() != 32000 {
			t.Fatal("the later assistant start replaced the original signed call timing")
		}
	}
	if scenario == "replaced public messages" && call.body.(*protocol.ModelCallBody).GetStartedMillis() != originalStartedAt.UnixMilli() {
		t.Fatal("the original receipt depended on the mutable public message roles")
	}
}

// The remote router copies the rendered request for each separately charged attempt. A shallow copy still
// refers to the same rendered message slice. A replacement renders a new slice under the new selection.
func testHarnessStrongAttempt(sent, framed *InferRequest, sendsFramed, legacy bool) bool {
	// The injected legacy router still sends the original pointer and creates no routed attempt.
	if legacy {
		return sendsFramed && sent != nil && sent == framed && sent.turnCharge == nil
	}
	if sent == nil || framed == nil || sent == framed || sent.turnCharge == nil || framed.turnCharge != nil ||
		len(sent.Messages) == 0 || len(framed.Messages) == 0 {
		return false
	}
	sameFrame := &sent.Messages[0] == &framed.Messages[0]
	if sameFrame != sendsFramed {
		return false
	}
	if sameFrame {
		actual, err := SessionRequestSha256Of(sent)
		original, renderErr := SessionRequestSha256Of(framed)
		if err != nil || renderErr != nil || actual != original {
			return false
		}
	}
	return true
}

// Compares the signed native call to the original typed logical request and exact output occurrence.
func validateHarnessStrongCall(t *testing.T, original *InferRequest, later *InferRequest, system, input, output, call testHarnessStrongRow,
	runId Id, agentId Id, budgetId Id, redacted bool) {
	t.Helper()
	originalHash, err := SessionRequestSha256Of(original)
	if err != nil {
		t.Fatal(err)
	}
	if later != nil {
		other, err := SessionRequestSha256Of(later)
		if err != nil || other == originalHash {
			t.Fatal("the later actual render did not change the ambient request")
		}
	}
	body := call.body.(*protocol.ModelCallBody)
	scope := body.GetContext()
	written, ok := output.body.(*protocol.SessionEntryBody)
	if !ok || len(scope.GetOutputNodeIds()) != 1 || !bytes.Equal(scope.GetOutputNodeIds()[0], written.GetNodeId()) ||
		!bytes.Equal(scope.GetInputNodeId(), input.body.(*protocol.SessionEntryBody).GetNodeId()) ||
		!bytes.Equal(scope.GetSystemNodeId(), system.body.(*protocol.SessionEntryBody).GetNodeId()) ||
		!bytes.Equal(written.GetParentNodeId(), scope.GetInputNodeId()) || !bytes.Equal(scope.GetRequestSha256(), originalHash[:]) ||
		!scope.GetExact() || call.header.GetSeq() <= output.header.GetSeq() || body.GetModel() != testHarnessResponseModel ||
		body.GetRoute() != RecordModelCallRouteDirect || body.GetProvider() != "directtest" || body.GetInputTokens() != 12 ||
		body.GetOutputTokens() != 7 || body.GetCacheReadTokens() != 3 || body.GetReportedMicroUsd() != 5 {
		t.Fatal("the signed model call did not name the original request and assistant")
	}
	if original.RunId == nil || *original.RunId != runId || original.AgentId == nil || *original.AgentId != agentId ||
		original.Budget == nil || *original.Budget != (InferBudgetRef{Kind: InferBudgetHarness, Id: budgetId}) {
		t.Fatal("the actual submitted request lost its run, agent or budget")
	}
	if err := SessionNodeCheck(written, &SessionNodeCheckArgs{ParentChainSha256: input.body.(*protocol.SessionEntryBody).GetChainSha256()}); err != nil {
		t.Fatalf("the output does not extend its signed input: %v", err)
	}
	pi := &HarnessPiEntry{}
	err = json.Unmarshal(written.GetItem(), pi)
	if err != nil || pi.Message() == nil {
		t.Fatalf("the signed output is not a message: %v", err)
	}
	if redacted {
		// the call is signed over the answer as the record holds it, with a marker where the key stood (§24.6, D-SCRUB-7)
		text := pi.Message().Text()
		if !strings.HasPrefix(text, testHarnessStrongKeyText) || text == testHarnessStrongKeyText || bytes.Contains(written.GetItem(), []byte(testHarnessStrongKey)) {
			t.Fatal("the signed output does not hold a marker in place of the key")
		}
	} else if pi.Message().Text() != "an ordinary Strong response" {
		t.Fatal("the signed output lost the actual assistant response")
	}
	if usage := harnessResponseUsageOf(pi.Message()); usage == nil || usage.Call == nil || usage.Call.ChargeNanoUsd != 4250 {
		t.Fatal("the signed assistant did not retain the original stream usage")
	}
}

// Stages a synthetic authorization change during the existing second taint read.
type testHarnessStrongTaintRead func(Id) bool

// Reports the fixture's run taint.
func (self testHarnessStrongTaintRead) RunTainted(runId Id) bool {
	return self(runId)
}

// Allows a deposit to the same vault in place of its original direct write.
type testHarnessStrongDepositAuth struct {
	*testRecordVaultAuth
}

// Ends the direct stream right.
func (self testHarnessStrongDepositAuth) Writes(Id, Id) bool {
	return false
}

// Grants a deposit to this fixture's vault.
func (self testHarnessStrongDepositAuth) Deposits(repoId Id, sidecarId Id) bool {
	return self.Consented(repoId, sidecarId)
}

// The original writer can commit beside the assistant only at the checked vault and routing mode, without spooling.
func TestHarnessStrongModelCallKeepsSignedVault(t *testing.T) {
	for _, scenario := range []string{"same authorized scope", "different vault", "no remaining authorization", "deposit replaces direct", "locked signer"} {
		testHarnessStrongVault(t, scenario)
	}
}

// Runs an isolated writer control with a synthetic authorization change at the final taint read.
func testHarnessStrongVault(t *testing.T, scenario string) {
	t.Helper()
	t.Log(scenario)
	world := newTestRecordBodyWorld()
	instance, _, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	store := instance.Store(&testNetworkId)
	recordStore, err := store.Directory(recordComponentName, recordComponentName)
	if err != nil {
		t.Fatal(err)
	}
	spool, err := NewSpool(store, DefaultSidecarSettings().Ingest)
	if err != nil {
		t.Fatal(err)
	}
	original := world.auth
	sameVault := *original
	freshPin := *original.fuzzRecordAuth
	freshPin.pin = &bridge.AuthPin{Version: 8, Chain: bytes.Repeat([]byte{8}, 32)}
	sameVault.fuzzRecordAuth = &freshPin
	other := *original
	authB := *other.fuzzRecordAuth
	authB.logId = NewId()
	authB.pin = &bridge.AuthPin{Version: 8, Chain: bytes.Repeat([]byte{8}, 32)}
	other.fuzzRecordAuth = &authB
	var current RecordAuthView = original
	taintReads, finalAuthReads, signCalls := 0, 0, 0
	locked := scenario == "locked signer"
	record := world.recordWith(t, recordStore, func(args *SidecarRecordArgs) {
		args.Auth = func() RecordAuthView {
			if taintReads == 2 {
				finalAuthReads++
			}
			return current
		}
		args.Spool = spool
		args.Runs = testHarnessStrongTaintRead(func(_ Id) bool {
			taintReads++
			if taintReads == 2 {
				switch scenario {
				case "same authorized scope":
					current = &sameVault
				case "different vault":
					current = &other
				case "no remaining authorization":
					current = RecordAuthUnavailable{}
				case "deposit replaces direct":
					current = testHarnessStrongDepositAuth{testRecordVaultAuth: original}
				}
				return true
			}
			return false
		})
		sign := args.Sign
		args.Sign = func(purpose string, kind bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
			signCalls++
			if locked {
				return nil, ErrSidecarStoreLocked
			}
			return sign(purpose, kind, body, agentId)
		}
	})
	runId := NewId()
	draft := &RecordDraft{Kind: RecordKindModelCall, Source: RecordSourceObserved, RunId: &runId,
		Body: &protocol.ModelCallBody{Model: testHarnessResponseModel, Provider: "directtest", Route: RecordModelCallRouteDirect}}
	before := spool.ByteCount()
	refs, err := record.writer.appendModelCallInVault(draft, original.logId)
	if taintReads != 2 || finalAuthReads != 1 || spool.ByteCount() != before {
		t.Fatal("the scoped append did not reach final authorization or went to the spool")
	}
	rows := testHarnessStrongRows(t, recordStore, world, original.logId)
	if scenario == "same authorized scope" {
		record.writer.stateLock.Lock()
		queue := record.writer.logQueues[original.logId]
		queued := queue != nil && queue.waitingSeqEntries[1] != nil
		record.writer.stateLock.Unlock()
		if err != nil || len(refs) != 1 || refs[0].Spooled || refs[0].LogId != original.logId || len(rows) != 1 ||
			!rows[0].header.GetTainted() || rows[0].header.GetPolicyVersion() != sameVault.Pin().GetVersion() ||
			!queued || signCalls != 1 {
			t.Fatalf("the signed record lost its vault, policy or latest taint: %v", err)
		}
		return
	}
	wantSignCalls := 0
	if locked {
		wantSignCalls = 1
	}
	if err == nil || len(refs) != 0 || len(rows) != 0 || signCalls != wantSignCalls ||
		len(testHarnessStrongRows(t, recordStore, world, authB.logId)) != 0 {
		t.Fatalf("the refused scoped receipt signed, retried, or escaped its vault: %v", err)
	}
	if locked {
		refs, err = record.Writer().Append(draft)
		if err != nil || len(refs) != 1 || !refs[0].Spooled || spool.ByteCount() <= before || signCalls != 2 {
			t.Fatalf("the independent ordinary append lost its spool fallback: %v", err)
		}
	}
}
