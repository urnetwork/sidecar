//go:build !ios_extension && !sidecar_http && !js && !wasip1

// A native turn receipt (harness_record.go) over calls whose context or output holds a large part (DESIGN-COMPUTE
// §24.5): the dispatch is held to the request as rendered to be sent, never to the recorded form's request_sha256,
// which names each part by its reference; an output part kept whole is checked against the item the Harness wrote;
// an input part kept by hash and size alone leaves the call signed over a context that is not exact (§24.10);
// and an output kept so leaves the call a gap. Through the real Prompt path, two calls, a large
// prompt and a large answer, each sign a model_call whose request_sha256 a reader recomputes from the signed nodes.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One receipt ready for its append, and the append that extends its input: an assistant message long enough to keep
// its text as a part, cut whole or, where omit, kept by hash and size.
type testHarnessReceiptAppend struct {
	journal     *harnessSessionJournal
	store       *SessionJournal
	receipt     *harnessTurnReceipt
	node        *HarnessJournalNode
	sessionNode *SessionNode
	output      *SessionJournaled
}

// A receipt whose render named recorded and sent, dispatched as dispatched, and its assistant append.
func newTestHarnessReceiptAppend(t *testing.T, text string, omit bool, recorded [sha256.Size]byte, sent [sha256.Size]byte,
	dispatched [sha256.Size]byte) *testHarnessReceiptAppend {
	t.Helper()
	runId, agentId, vault := NewId(), NewId(), NewId()
	inputKey := NewHarnessPiEntryId()
	inputChain := sha256.Sum256([]byte("the input's chain"))
	journal := &harnessSessionJournal{}
	store := &SessionJournal{}
	message := NewHarnessPiAssistantMessage(&HarnessPiAssistant{Model: testHarnessResponseModel,
		Content: []*HarnessPiBlock{NewHarnessPiTextBlock(text)}})
	entry := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), inputKey, time.UnixMilli(1_800_000_000_000), message)
	node := &HarnessJournalNode{RunId: runId, AgentId: agentId, Entry: entry}
	_, sessionNode, err := SessionNodeOfHarness(node, nil)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := sessionItemDecode(sessionNode.Item)
	if err != nil {
		t.Fatal(err)
	}
	item, cuts, err := sessionCutParts(decoded, DefaultRecordBodySettings(), func(uint64) bool { return !omit })
	if err != nil {
		t.Fatal(err)
	}
	parts := []*protocol.SessionPart{}
	for _, cut := range cuts {
		parts = append(parts, cut.part)
	}
	itemSha256 := sessionItemSha256(item)
	output := &SessionJournaled{Key: entry.Id(), NodeId: NewId(), ItemSha256: itemSha256,
		ChainSha256: sessionChainSha256(inputChain[:], itemSha256[:]), Item: item, Parts: parts,
		Entry: &RecordEntryRef{LogId: vault, EntryId: NewId(), Seq: 9, Leaf: sha256.Sum256([]byte("leaf")),
			Commitment: sha256.Sum256([]byte("commitment"))}}
	receipt := &harnessTurnReceipt{journal: journal, runId: runId, agentId: agentId, ended: true, store: store, vault: vault,
		inputKey: inputKey, inputChain: inputChain, sentSha256: sent,
		dispatched: inferDispatchedCall{requestSha256: dispatched, requestHashed: true},
		context:    &protocol.CallContext{RequestSha256: recorded[:], Exact: true}}
	return &testHarnessReceiptAppend{journal: journal, store: store, receipt: receipt, node: node, sessionNode: sessionNode, output: output}
}

// Offers the append to the receipt and answers whether it took the output.
func (self *testHarnessReceiptAppend) take() bool {
	self.receipt.takeAppend(self.journal, self.store, self.node, self.sessionNode, self.output)
	return self.receipt.output != nil
}

// The receipt takes an output with a whole part, and holds the dispatch to the request as sent, not to the recorded
// form's hash, whose parts are references.
func TestHarnessTurnReceiptTakesAWholeOutputPart(t *testing.T) {
	text := strings.Repeat("The delivery notes are available to the reviewer.\n", 400)
	recorded := sha256.Sum256([]byte("the request as recorded, each part by its reference"))
	sent := sha256.Sum256([]byte("the request as sent, each part's bytes in place"))

	whole := newTestHarnessReceiptAppend(t, text, false, recorded, sent, sent)
	if len(whole.output.Parts) != 1 || whole.output.Parts[0].GetOmitted() {
		t.Fatal("the fixture's output did not keep one whole part")
	}
	if !whole.take() || whole.receipt.output.EntryId != whole.output.Entry.EntryId ||
		len(whole.receipt.context.GetOutputNodeIds()) != 1 || !bytes.Equal(whole.receipt.context.GetOutputNodeIds()[0], whole.output.NodeId.Bytes()) ||
		!bytes.Equal(whole.receipt.context.GetRequestSha256(), recorded[:]) {
		t.Fatal("the receipt refused an output whose part is whole, or lost the recorded request hash")
	}

	// the old rule's match: a dispatch equal to the recorded form's hash is not the request rendered to be sent
	if asRecorded := newTestHarnessReceiptAppend(t, text, false, recorded, sent, recorded); asRecorded.take() {
		t.Fatal("the receipt took a dispatch that is not the request it rendered")
	}
	other := sha256.Sum256([]byte("another request"))
	if changed := newTestHarnessReceiptAppend(t, text, false, recorded, sent, other); changed.take() {
		t.Fatal("the receipt took a dispatch of another request")
	}

	// kept by hash and size alone, the output is not whole
	if omitted := newTestHarnessReceiptAppend(t, text, true, recorded, sent, sent); !omitted.output.Parts[0].GetOmitted() || omitted.take() {
		t.Fatal("the receipt took an output whose part is omitted")
	}

	// a part whose bytes are not the text the Harness wrote
	forged := newTestHarnessReceiptAppend(t, text, false, recorded, sent, sent)
	forgedPart := proto.CloneOf(forged.output.Parts[0])
	forgedPart.Sha256 = bytes.Repeat([]byte{0x5a}, sha256.Size)
	forged.output.Parts = []*protocol.SessionPart{forgedPart}
	if forged.take() {
		t.Fatal("the receipt took an output whose part is not its own")
	}
	// the text the Harness wrote changed after the cut
	edited := newTestHarnessReceiptAppend(t, text, false, recorded, sent, sent)
	editedMessage := NewHarnessPiAssistantMessage(&HarnessPiAssistant{Model: testHarnessResponseModel,
		Content: []*HarnessPiBlock{NewHarnessPiTextBlock(text[:len(text)-2] + "!\n")}})
	otherEntry := NewHarnessPiMessageEntry(edited.node.Entry.Id(), edited.receipt.inputKey, time.UnixMilli(1_800_000_000_000), editedMessage)
	if _, otherNode, err := SessionNodeOfHarness(&HarnessJournalNode{RunId: edited.node.RunId, AgentId: edited.node.AgentId,
		Entry: otherEntry}, nil); err != nil {
		t.Fatal(err)
	} else {
		edited.sessionNode = otherNode
	}
	if edited.take() {
		t.Fatal("the receipt took an output whose part does not hold the Harness's text")
	}
	// a small output has no part and is taken as before
	small := newTestHarnessReceiptAppend(t, "an ordinary answer", false, recorded, sent, sent)
	if len(small.output.Parts) != 0 || !small.take() {
		t.Fatal("the receipt refused a small output")
	}
}

// A run's signed rows, session_blob pieces skipped: each header verified and chained, each body opened.
func testHarnessReceiptPartsRows(t *testing.T, store SidecarStore, world *testRecordBodyWorld, logId Id) []testHarnessStrongRow {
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
	rows := []testHarnessStrongRow{}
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
		if header.GetSeq() != uint64(i+1) || !bytes.Equal(header.GetPrevSha256(), previous[:]) || stored.LeafHash() != entry.Leaf {
			t.Fatalf("record %d lost its chain position", i+1)
		}
		previous = entry.Leaf
		if RecordKind(header.GetKind()) == RecordKindSessionBlob {
			continue
		}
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

// request_sha256 recomputed as a reader does (§24.6): the path from the call's input node to its root, each node as
// signed with its parts by reference, rendered by the renderer the call names with its params.
func testHarnessReceiptRecordedSha256(t *testing.T, nodes map[Id]*protocol.SessionEntryBody, call *protocol.CallContext) [sha256.Size]byte {
	t.Helper()
	renderer, err := SessionRendererOf(call.GetRenderer())
	if err != nil {
		t.Fatal(err)
	}
	path := []*SessionRenderNode{}
	byId := map[Id]*SessionRenderNode{}
	for nodeId := Id(call.GetInputNodeId()); ; {
		body, ok := nodes[nodeId]
		if !ok {
			t.Fatalf("the call's path names node %s, which is not signed", nodeId)
		}
		node := &SessionRenderNode{NodeId: nodeId, Type: SessionNodeType(body.GetType()), Item: body.GetItem(), Parts: body.GetParts()}
		path = append([]*SessionRenderNode{node}, path...)
		byId[nodeId] = node
		if len(body.GetParentNodeId()) == 0 {
			break
		}
		nodeId = Id(body.GetParentNodeId())
	}
	systemNodeId := Id(call.GetSystemNodeId())
	input, err := renderer.Context(path, &systemNodeId, func(nodeId Id) (*SessionRenderNode, bool) {
		node, ok := byId[nodeId]
		return node, ok
	})
	if err != nil {
		t.Fatal(err)
	}
	input.Params = call.GetParams()
	hash, err := SessionRequestSha256(renderer, input)
	if err != nil {
		t.Fatal(err)
	}
	return hash
}

// The run's missed_event gaps.
func testHarnessReceiptMissedEvents(t *testing.T, runs *RunStore, runId Id) int {
	t.Helper()
	file, err := runs.Get(runId)
	if err != nil {
		t.Fatal(err)
	}
	missed := 0
	for _, gap := range file.Gaps {
		if code, count, ok := RecordCoverageGapParse(gap); ok && code == RecordCoverageGapMissedEvent {
			missed += count
		}
	}
	return missed
}

// Calls whose context or output holds a large part are recorded through the Prompt path, and an omitted output part
// leaves its call a gap.
func TestHarnessStrongReceiptRecordsCallsWithParts(t *testing.T) {
	for _, scenario := range []string{"whole parts", "omitted output part"} {
		testHarnessStrongParts(t, scenario)
	}
}

// Past a storage cap a prompt too large for its node is kept by hash and size alone. Its call, and the one after it over
// the same context, are still signed: inexact, over the hash of the form recorded, which a reader recomputes (§24.10).
func TestHarnessStrongReceiptRecordsCallsOverAnOmittedPrompt(t *testing.T) {
	testHarnessStrongParts(t, "omitted input part")
}

// A prompt holding a key of ur's own format is sent and recorded with its marker, and every call of the run from then on
// is recorded over a context that says it is not exact (§24.6), not lost as a gap.
func TestHarnessStrongReceiptRecordsCallsOverARedaction(t *testing.T) {
	testHarnessStrongParts(t, "redacted context")
}

// A mentor's consult, a judge's grade and a summary are calls of the run: each signs a model_call beside the turn's, its
// request recomputed by a reader and its answer kept whole, and the run's cost counts it. The consult and the grade are
// sent without the run's tools.
func TestHarnessStrongReceiptRecordsAdvisoryCalls(t *testing.T) {
	testHarnessStrongParts(t, "advisory calls")
}

// A consult whose stream ends before its answer, as the run's end cuts a step review, was sent and wrote nothing: its
// call is signed with its context and no output, and counts in the run's cost, with no gap. A gap would leave every run a
// mentor was still reading unmeasured (D-PAR-12).
func TestHarnessStrongReceiptRecordsACutConsult(t *testing.T) {
	testHarnessStrongParts(t, "cut consult")
}

// A turn whose stream breaks after its first words, before its usage, is signed over what came and names the request id
// it was sent under, by which its charge leads to the run (§6.8).
func TestHarnessStrongReceiptNamesTheRequestOfACutTurn(t *testing.T) {
	testHarnessStrongParts(t, "cut turn")
}

// A prompt and an answer that hold a secret are sealed with its marker, and every call of the run is still signed: inexact,
// its request_sha256 the recorded form's, which a reader recomputes, and its answer named. Before, the run's record named
// no call after the first value it kept back (§24.6, D-SCRUB-7).
func TestHarnessStrongReceiptRecordsCallsWithAMarker(t *testing.T) {
	testHarnessStrongParts(t, "a kept back value")
}

// A chat that begins while nothing can be sealed, as after a start without a network, waits in the spool with its calls. Each call is
// on record all the same, sealed after its answer: those of the start, one over nodes that waited once, and one that falls into the spool
// again.
func TestHarnessStrongReceiptRecordsCallsThatWaitInTheSpool(t *testing.T) {
	testHarnessStrongParts(t, "in the spool")
}

// A summary whose model answered whole and that did not reach the conversation, as where a stop came beside the answer or
// the write of its branch failed, is in the record: the person's next press takes it and pays for no other.
func TestHarnessCompactTakesTheSummaryTheRecordHolds(t *testing.T) {
	testHarnessStrongParts(t, "a summary not put in")
}

// The recorder's log, whose warnings say why a call isn't recorded.
type testReceiptPartsLog struct {
	Logger

	t *testing.T
}

func (self testReceiptPartsLog) Warningf(format string, args ...any) {
	self.t.Logf(format, args...)
}

// Runs the scenario's prompts through a native Harness on the signed record and checks its model_call entries.
func testHarnessStrongParts(t *testing.T, scenario string) {
	t.Helper()
	t.Log(scenario)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	infer, _, _ := testInferHarnessStrengthCheck(t)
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
	var isLocked atomic.Bool
	isLocked.Store(scenario == "in the spool")
	record := world.recordWith(t, recordStore, func(args *SidecarRecordArgs) {
		args.Clock, args.Runs, args.Spool = clock, sessionGatewayRunStore{runs: runs}, spool
		sign := args.Sign
		args.Sign = func(purpose string, signedType bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
			if isLocked.Load() {
				return nil, ErrSidecarStoreLocked
			}
			return sign(purpose, signedType, body, agentId)
		}
	})
	gaps := []string{}
	sessions, err := NewSessionJournal(&SessionJournalArgs{Record: record, Store: sessionStore, Redactor: spool.Redactor(),
		Clock: clock, Ingest: ingest, Gap: func(_ Id, code string) { gaps = append(gaps, code) }})
	if err != nil {
		t.Fatal(err)
	}
	if scenario == "omitted output part" || scenario == "omitted input part" {
		// past the history cap a part that needs a blob is kept by hash and size (§24.10)
		sessions.SetCapped(func() bool { return true })
	}
	journal := newHarnessSessionJournal(func() (harnessSessionStore, error) { return sessions, nil })
	recorder := newHarnessRecorder(&harnessRecorderArgs{
		Writer:  func() (RecordWriter, error) { return record.Writer(), nil },
		Runs:    runs,
		Clock:   clock,
		Catalog: infer.router.Catalog,
		Log:     testReceiptPartsLog{Logger: NewNoopLogger(), t: t},
	}, journal)
	receipts := []*harnessTurnReceipt{}
	observe := func(id Id, event *HarnessEvent) {
		if event.Type == HarnessEventMessageEnd && event.turnReceipt != nil {
			receipts = append(receipts, event.turnReceipt)
		}
		journal.observe(id, event)
	}
	settings := DefaultHarnessSettings()
	settings.RetryCount = 0
	tools := map[string]*HarnessToolSpec{}
	if scenario == "advisory calls" {
		// a weak model's turn is offered the profile's own names only, whatever stands behind them
		tools["read"] = harnessLoopTool("read", "", HarnessToolTierRead, nil)
	}
	harness, err := NewHarness(&HarnessArgs{Settings: settings, Router: &harnessSidecarRouter{sidecar: host}, Journal: journal,
		Observer: observe, Runs: runs, Skill: &harnessTestSkill{text: "Answer briefly."}, Clock: clock,
		WorkspaceParent: t.TempDir(), Tools: tools, TurnHooks: map[string]HarnessTurnHook{}})
	if err != nil {
		t.Fatal(err)
	}
	defer harness.Close()
	recorder.bind(harness)
	started, err := harness.NewAgent(ctx, &HarnessAgentSpec{Model: testHarnessResponseModel, Budget: &HarnessBudget{Id: NewId()}})
	if err != nil {
		t.Fatal(err)
	}
	agent := started.(*harnessAgent)

	longPrompt := strings.Repeat("Check each delivery against its manifest.\n", 400)
	longAnswer := strings.Repeat("The delivery notes are available to the reviewer.\n", 400)
	prompts := []string{longPrompt, "Summarize the checks."}
	answers := []string{longAnswer, "Every delivery matched its manifest."}
	if scenario == "omitted output part" {
		// a short prompt, so the context holds no part and only the output's part is omitted
		prompts, answers = []string{"List the deliveries."}, []string{longAnswer}
	}
	if scenario == "omitted input part" {
		answers = []string{"Each delivery was checked.", "Every delivery matched its manifest."}
	}
	if scenario == "advisory calls" {
		prompts, answers = []string{"List the deliveries."}, []string{"Two deliveries came.", "PASS", "[]", "The run listed two deliveries."}
	}
	if scenario == "cut consult" {
		prompts, answers = []string{"List the deliveries."}, []string{"Two deliveries came.", ""}
	}
	if scenario == "cut turn" {
		prompts, answers = []string{"List the deliveries."}, []string{""}
	}
	if scenario == "a summary not put in" {
		prompts, answers = []string{"List the deliveries."}, []string{"Two deliveries came.", "The run listed two deliveries."}
	}
	if scenario == "in the spool" {
		prompts = []string{"List the deliveries.", "Which came first?", "And the last?"}
		answers = []string{"Three deliveries came.", "The one from the north.", "The one from the coast."}
	}
	secret := testScrubToken("ghp_", testScrubAlnum, 36, 131)
	if scenario == "a kept back value" {
		prompts, answers = []string{"Deploy with " + secret + ".", "Did it work?"}, []string{"It deploys with " + secret + ".", "It did."}
	}
	key := testScrubToken("ur_sk_", testScrubAlnum, 32, 24)
	if scenario == "redacted context" {
		prompts, answers = []string{"The depot's key is " + key + ".", "Which key is it?"}, []string{"Noted.", "The depot's."}
	}
	// each call's own request id, which the path names once the provider answers
	requestIds := make([]Id, len(answers))
	for i := range requestIds {
		requestIds[i] = NewId()
	}
	var turn atomic.Int32
	infer.direct.script = func(ctx context.Context, _ *InferCall, emit InferEmit) error {
		index := turn.Add(1) - 1
		answer := answers[index]
		emit(&InferEvent{Kind: InferEventStart, requestId: requestIds[index]})
		if scenario == "cut turn" {
			emit(&InferEvent{Kind: InferEventText, Text: "Two deliv"})
		}
		if answer == "" {
			return errors.New("the provider's stream broke")
		}
		emit(&InferEvent{Kind: InferEventUsage, Usage: &InferUsage{InputTokens: 12, OutputTokens: 7, ChargeNanoUsd: 4250}})
		emit(&InferEvent{Kind: InferEventText, Text: answer})
		return nil
	}
	// lets what was written until now be sealed, or not
	setLocked := func(locked bool) {
		t.Helper()
		if err := recorder.wait(ctx, agent.run.Id()); err != nil {
			t.Fatal(err)
		}
		if isLocked.Store(locked); locked {
			return
		}
		if err := record.DrainSpool(ctx); err != nil {
			t.Fatal(err)
		}
	}
	for i, prompt := range prompts {
		if scenario == "in the spool" {
			if rows := testHarnessReceiptPartsRows(t, recordStore, world, world.auth.logId); (len(rows) == 0) != (i < 2) {
				t.Fatalf("%d entries are sealed before prompt %d", len(rows), i)
			}
			if 0 < i {
				setLocked(i == 2)
			}
		}
		if err := agent.Prompt(ctx, prompt, nil); err != nil {
			t.Fatal(err)
		}
		if err := agent.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if scenario == "in the spool" {
		setLocked(false)
	}
	if scenario == "advisory calls" {
		testHarnessAdvisoryCalls(t, ctx, agent, testInferHarnessStrengthResolution(t, infer, testHarnessResponseModel), answers[1:])
	}
	if scenario == "cut consult" {
		model := testInferHarnessStrengthResolution(t, infer, testHarnessResponseModel)
		if answer, err := agent.advisoryCall(ctx, "Review the list.", model, harnessAdvisoryMentor); err == nil || answer != "" {
			t.Fatalf("a cut consult answered %q: %v", answer, err)
		}
	}
	if scenario == "a summary not put in" {
		model := testInferHarnessStrengthResolution(t, infer, testHarnessResponseModel)
		if answer, err := agent.summarize(ctx, harnessCompactionInstructionFor(0, false, ""), model); err != nil || answer != answers[1] {
			t.Fatalf("the summary answered %q: %v", answer, err)
		}
		// an answer more than the two calls would be a call paid twice, which the count below refuses
		answers = append(answers, "Another summary.")
		requestIds = append(requestIds, NewId())
		if err := agent.Compact(ctx, ""); err != nil {
			t.Fatal(err)
		}
		if made := len(infer.direct.called()); made != 2 || !harnessNothingSinceSummary(agent.contextNodes) ||
			!strings.Contains(testHarnessContextText(agent), answers[1]) {
			t.Fatalf("%d model calls for a prompt and one summary, and the context %q", made, testHarnessContextText(agent))
		}
		return
	}
	calls := infer.direct.called()
	if len(calls) != len(answers) || len(receipts) != len(prompts) {
		t.Fatalf("%d calls dispatched and %d receipts for %d answers", len(calls), len(receipts), len(answers))
	}

	runId := agent.run.Id()
	// an entry is written behind the call it is of, and the last one's may still wait its turn
	if err := recorder.wait(ctx, runId); err != nil {
		t.Fatal(err)
	}
	rows := testHarnessReceiptPartsRows(t, recordStore, world, world.auth.logId)
	nodes := map[Id]*protocol.SessionEntryBody{}
	var modelCalls []*protocol.ModelCallBody
	for _, row := range rows {
		switch body := row.body.(type) {
		case *protocol.SessionEntryBody:
			nodes[Id(body.GetNodeId())] = body
		case *protocol.ModelCallBody:
			modelCalls = append(modelCalls, body)
		}
	}
	missed := testHarnessReceiptMissedEvents(t, runs, runId)
	for i, body := range modelCalls {
		// a call that ended before its usage names its request too: its charge names the same id (§6.8, §9.4)
		if body.GetRequestId() != requestIds[i].String() {
			t.Fatalf("model call %d names the request %q, not its own %s", i, body.GetRequestId(), requestIds[i])
		}
	}
	if scenario == "cut turn" {
		if len(modelCalls) != 1 || missed != 0 || len(modelCalls[0].GetContext().GetOutputNodeIds()) != 1 || modelCalls[0].GetOutputTokens() != 0 {
			t.Fatalf("a cut turn signed %d model calls with %d missed events: %v", len(modelCalls), missed, modelCalls)
		}
		return
	}
	if scenario == "omitted output part" {
		// the render was taken, so the gap is the output's omitted part
		if len(modelCalls) != 0 || missed != 1 || receipts[0].context == nil || receipts[0].output != nil {
			t.Fatalf("an omitted output part signed %d model calls with %d missed events", len(modelCalls), missed)
		}
		if run := recorder.runs[runId]; run == nil || len(run.cost.Usage) != 1 || run.cost.Usage[0].Calls != 1 {
			t.Fatal("the gap's call was not counted toward the run's cost")
		}
		return
	}
	if scenario == "omitted input part" {
		if len(modelCalls) != 2 || missed != 0 {
			t.Fatalf("calls over an omitted prompt signed %d model calls with %d missed events, want 2 and 0", len(modelCalls), missed)
		}
		prompt := nodes[Id(modelCalls[0].GetContext().GetInputNodeId())]
		text := sha256.Sum256([]byte(longPrompt))
		if parts := prompt.GetParts(); len(parts) != 1 || !parts[0].GetOmitted() || len(parts[0].GetBlobEntryIds()) != 0 ||
			parts[0].GetSize() != uint64(len(longPrompt)) || !bytes.Equal(parts[0].GetSha256(), text[:]) {
			t.Fatal("the long prompt is not one part kept by hash and size")
		}
		for i, body := range modelCalls {
			call := body.GetContext()
			recorded := testHarnessReceiptRecordedSha256(t, nodes, call)
			sent, err := SessionRequestSha256Of(calls[i].Request)
			if err != nil || call.GetExact() || len(call.GetOutputNodeIds()) != 1 || !bytes.Equal(recorded[:], call.GetRequestSha256()) ||
				receipts[i].sentSha256 != sent || receipts[i].dispatched.requestSha256 != sent {
				t.Fatalf("call %d: exact %t with %d outputs, or its hashes are not the recorded form's and the request's: %v", i, call.GetExact(),
					len(call.GetOutputNodeIds()), err)
			}
		}
		if !slices.Equal(gaps, []string{RecordCoverageGapOversize}) {
			t.Fatalf("the run does not count its omitted prompt once: %q", gaps)
		}
		return
	}
	if scenario == "a kept back value" {
		if len(modelCalls) != len(answers) || missed != 0 {
			t.Fatalf("a run with a kept back value signed %d model calls with %d missed events", len(modelCalls), missed)
		}
		for _, node := range nodes {
			if bytes.Contains(node.GetItem(), []byte(secret)) {
				t.Fatal("a session entry holds the value")
			}
		}
		for i, body := range modelCalls {
			call := body.GetContext()
			if call.GetExact() || len(call.GetOutputNodeIds()) != 1 {
				t.Fatalf("call %d: exact %t with %d outputs", i, call.GetExact(), len(call.GetOutputNodeIds()))
			}
			sent, err := SessionRequestSha256Of(calls[i].Request)
			if recorded := testHarnessReceiptRecordedSha256(t, nodes, call); err != nil || !bytes.Equal(recorded[:], call.GetRequestSha256()) || recorded == sent ||
				receipts[i].sentSha256 != sent {
				t.Fatalf("call %d: a reader does not recompute the recorded form, or it is the request sent: %v", i, err)
			}
		}
		if output := nodes[Id(modelCalls[0].GetContext().GetOutputNodeIds()[0])]; output.GetRedactions() != 1 || !bytes.Contains(output.GetItem(), []byte("[REDACTED:github-pat:")) {
			t.Fatalf("the first call's answer is recorded with %d markers", output.GetRedactions())
		}
		return
	}
	if scenario == "in the spool" {
		if len(modelCalls) != len(answers) || missed != 0 || len(gaps) != 0 {
			t.Fatalf("a run that waited signed %d model calls with %d missed events, and counts %q", len(modelCalls), missed, gaps)
		}
		sealedSeqs := map[Id]uint64{}
		for _, row := range rows {
			switch body := row.body.(type) {
			case *protocol.SessionEntryBody:
				sealedSeqs[Id(body.GetNodeId())] = row.header.GetSeq()
			case *protocol.ModelCallBody:
				for _, nodeId := range [][]byte{body.GetContext().GetInputNodeId(), body.GetContext().GetOutputNodeIds()[0]} {
					if seq := sealedSeqs[Id(nodeId)]; seq == 0 || row.header.GetSeq() <= seq {
						t.Fatal("a call is sealed before what it is of")
					}
				}
			}
		}
		for i, body := range modelCalls {
			call := body.GetContext()
			recorded := testHarnessReceiptRecordedSha256(t, nodes, call)
			sent, err := SessionRequestSha256Of(calls[i].Request)
			if err != nil || !call.GetExact() || !bytes.Equal(recorded[:], call.GetRequestSha256()) || recorded != sent {
				t.Fatalf("call %d: a reader does not recompute the request sent: %v", i, err)
			}
			if !bytes.Contains(nodes[Id(call.GetInputNodeId())].GetItem(), []byte(prompts[i])) ||
				!bytes.Contains(nodes[Id(call.GetOutputNodeIds()[0])].GetItem(), []byte(answers[i])) {
				t.Fatalf("call %d is of another prompt or answer", i)
			}
		}
		return
	}
	if scenario == "advisory calls" {
		if len(modelCalls) != len(answers) || missed != 0 {
			t.Fatalf("a turn and three advisory calls signed %d model calls with %d missed events", len(modelCalls), missed)
		}
		for i, body := range modelCalls {
			call := body.GetContext()
			recorded := testHarnessReceiptRecordedSha256(t, nodes, call)
			sent, err := SessionRequestSha256Of(calls[i].Request)
			if err != nil || !call.GetExact() || !bytes.Equal(recorded[:], call.GetRequestSha256()) || recorded != sent {
				t.Fatalf("call %d: a reader does not recompute the request sent: %v", i, err)
			}
			if noTools := i == 1 || i == 2; noTools != (len(calls[i].Request.Tools) == 0) || noTools != (calls[i].Request.ToolChoice == "none") {
				t.Fatalf("call %d offers %d tools under %q", i, len(calls[i].Request.Tools), calls[i].Request.ToolChoice)
			}
			if len(call.GetOutputNodeIds()) != 1 || !bytes.Contains(nodes[Id(call.GetOutputNodeIds()[0])].GetItem(), []byte(answers[i])) ||
				body.GetReportedMicroUsd() == 0 {
				t.Fatalf("call %d: its entry lacks the answer or the charge", i)
			}
		}
		if run := recorder.runs[runId]; run == nil || len(run.cost.Usage) != 1 || run.cost.Usage[0].Calls != uint64(len(answers)) {
			t.Fatal("the run's cost does not count every advisory call")
		}
		return
	}
	if scenario == "cut consult" {
		if len(modelCalls) != 2 || missed != 0 {
			t.Fatalf("a turn and a cut consult signed %d model calls with %d missed events", len(modelCalls), missed)
		}
		call := modelCalls[1].GetContext()
		recorded := testHarnessReceiptRecordedSha256(t, nodes, call)
		sent, err := SessionRequestSha256Of(calls[1].Request)
		if err != nil || !call.GetExact() || !bytes.Equal(recorded[:], call.GetRequestSha256()) || recorded != sent || len(call.GetOutputNodeIds()) != 0 {
			t.Fatalf("a reader does not recompute the cut consult's request, or it names %d outputs: %v", len(call.GetOutputNodeIds()), err)
		}
		if run := recorder.runs[runId]; run == nil || len(run.cost.Usage) != 1 || run.cost.Usage[0].Calls != 2 {
			t.Fatal("the run's cost does not count the cut consult")
		}
		return
	}
	if scenario == "redacted context" {
		if len(modelCalls) != 2 || missed != 0 {
			t.Fatalf("calls over a redaction signed %d model calls with %d missed events, want 2 and 0", len(modelCalls), missed)
		}
		for i, body := range modelCalls {
			call := body.GetContext()
			if recorded := testHarnessReceiptRecordedSha256(t, nodes, call); call.GetExact() || len(call.GetOutputNodeIds()) != 1 ||
				!bytes.Equal(recorded[:], call.GetRequestSha256()) {
				t.Fatalf("call %d: exact %t, %d outputs, or a reader does not recompute its recorded form", i, call.GetExact(), len(call.GetOutputNodeIds()))
			}
			sent, err := SessionRequestSha256Of(calls[i].Request)
			if err != nil || receipts[i].dispatched.requestSha256 != sent || receipts[i].sentSha256 == sent {
				t.Fatalf("call %d: the dispatch is not the masked form of the request rendered: %v", i, err)
			}
			for _, message := range calls[i].Request.Messages {
				if strings.Contains(message.Text(), key) {
					t.Fatalf("call %d sent the key", i)
				}
			}
		}
		for _, node := range nodes {
			if bytes.Contains(node.GetItem(), []byte(key)) {
				t.Fatal("a session entry holds the key")
			}
		}
		return
	}
	if len(modelCalls) != 2 || missed != 0 {
		t.Fatalf("calls with parts signed %d model calls with %d missed events, want 2 and 0", len(modelCalls), missed)
	}
	for i, body := range modelCalls {
		call := body.GetContext()
		if !call.GetExact() || len(call.GetOutputNodeIds()) != 1 {
			t.Fatalf("call %d: an inexact context or %d outputs", i, len(call.GetOutputNodeIds()))
		}
		// a reader's recomputation from the signed nodes is the recorded hash
		if recorded := testHarnessReceiptRecordedSha256(t, nodes, call); !bytes.Equal(recorded[:], call.GetRequestSha256()) {
			t.Fatalf("call %d: a reader does not recompute its request_sha256", i)
		}
		// the request sent is the one dispatched, and with a part in its context it is not the recorded form
		sent, err := SessionRequestSha256Of(calls[i].Request)
		if err != nil || receipts[i].dispatched.requestSha256 != sent || receipts[i].sentSha256 != sent ||
			bytes.Equal(sent[:], call.GetRequestSha256()) {
			t.Fatalf("call %d: the dispatch was not held to the request sent, or the forms agree: %v", i, err)
		}
		output, ok := nodes[Id(call.GetOutputNodeIds()[0])]
		if !ok || !bytes.Equal(output.GetParentNodeId(), call.GetInputNodeId()) {
			t.Fatalf("call %d: its output is not a signed node extending its input", i)
		}
		input := nodes[Id(call.GetInputNodeId())]
		if err := SessionNodeCheck(output, &SessionNodeCheckArgs{ParentChainSha256: input.GetChainSha256()}); err != nil {
			t.Fatalf("call %d: the output does not check against its input: %v", i, err)
		}
		parts := output.GetParts()
		wantParts := 0
		if i == 0 {
			wantParts = 1
			text := sha256.Sum256([]byte(longAnswer))
			if len(input.GetParts()) != 1 || input.GetParts()[0].GetOmitted() {
				t.Fatal("the long prompt is not one whole part of the first call's input")
			}
			if len(parts) == 1 && (parts[0].GetOmitted() || parts[0].GetSize() != uint64(len(longAnswer)) ||
				!bytes.Equal(parts[0].GetSha256(), text[:]) || len(parts[0].GetBlobEntryIds()) == 0) {
				t.Fatal("the first call's output part is not the answer, whole in blobs")
			}
		}
		if len(parts) != wantParts {
			t.Fatalf("call %d: its output holds %d parts, want %d", i, len(parts), wantParts)
		}
	}
	if modelCalls[1].GetContext().GetInputNodeId() == nil ||
		bytes.Equal(modelCalls[0].GetContext().GetInputNodeId(), modelCalls[1].GetContext().GetInputNodeId()) {
		t.Fatal("the second call did not continue from its own prompt")
	}
}

// What the nodes of agent's context hold, for an idle agent.
func testHarnessContextText(agent *harnessAgent) string {
	text := strings.Builder{}
	for _, node := range agent.contextNodes {
		line, _ := node.entry.Json()
		text.Write(line)
	}
	return text.String()
}

// Asks for a consult, a grade and a summary of the settled run, each on the turn's own model.
func testHarnessAdvisoryCalls(t *testing.T, ctx context.Context, agent *harnessAgent, model *InferCatalogResolution, answers []string) {
	t.Helper()
	for i, mode := range []harnessAdvisoryMode{harnessAdvisoryMentor, harnessAdvisoryJudge, harnessAdvisorySummary} {
		if answer, err := agent.advisoryCall(ctx, "Review the list.", model, mode); err != nil || answer != answers[i] {
			t.Fatalf("advisory call %d answered %q: %v", i, answer, err)
		}
	}
}

// One path node for a takeRender fixture: as sealed by native, or (native nil) read back from vault as the writer's
// own; its live item and its recorded form, cut as the journal cuts it.
func testHarnessReceiptPathNode(t *testing.T, runId Id, agentId Id, vault Id, native *SessionJournal, text string) (*harnessSessionNode, *SessionRenderNode) {
	t.Helper()
	message := NewHarnessPiUserMessage(text, nil, 1_800_000_000_000)
	entry := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), "", time.UnixMilli(1_800_000_000_000), message)
	node := &HarnessJournalNode{RunId: runId, Entry: entry}
	_, sessionNode, err := SessionNodeOfHarness(node, nil)
	if err != nil {
		t.Fatal(err)
	}
	liveItem, err := SessionHarnessEntryWithTrust(entry, false, "").Json()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := sessionItemDecode(sessionNode.Item)
	if err != nil {
		t.Fatal(err)
	}
	item, cuts, err := sessionCutParts(decoded, DefaultRecordBodySettings(), func(uint64) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	journaled := &SessionJournaled{Key: entry.Id(), NodeId: NewId(), Item: item}
	for _, cut := range cuts {
		journaled.Parts = append(journaled.Parts, cut.part)
	}
	held := &harnessSessionNode{node: node, journaled: journaled, native: native}
	if native != nil {
		node.AgentId = agentId
		journaled.Entry = &RecordEntryRef{LogId: vault, EntryId: NewId(), Seq: 3, Leaf: sha256.Sum256([]byte("leaf")),
			Commitment: sha256.Sum256([]byte("commitment"))}
	} else {
		// read back: no agent on the node, no seal of this journal, the reader's identity and vault
		node.archived, node.archivedLogId = journaled, vault
		node.recorded = &sessionRecordedNode{NodeId: journaled.NodeId}
	}
	return held, &SessionRenderNode{NodeId: journaled.NodeId, Item: liveItem}
}

// A render's path is taken when every node is the writer's in the call's vault: sealed by this journal, or, after a
// reopen, read back verified as the writer's own; and only when each node's recorded form is its live item whole.
func TestHarnessTurnReceiptTakesTheWritersPath(t *testing.T) {
	runId, agentId, vault := NewId(), NewId(), NewId()
	native := &SessionJournal{record: &SidecarRecord{writer: &recordWriter{}}}
	long := strings.Repeat("Check each delivery against its manifest.\n", 400)
	request := &InferRequest{Model: testHarnessResponseModel, RunId: &runId}
	sent, err := SessionRequestSha256Of(request)
	if err != nil {
		t.Fatal(err)
	}
	exact := true
	take := func(change func(reopened *harnessSessionNode, live []*SessionRenderNode, input *harnessSessionNode)) *harnessTurnReceipt {
		t.Helper()
		reopened, reopenedLive := testHarnessReceiptPathNode(t, runId, agentId, vault, nil, long)
		input, inputLive := testHarnessReceiptPathNode(t, runId, agentId, vault, native, "Summarize the checks.")
		live := []*SessionRenderNode{reopenedLive, inputLive}
		if change != nil {
			change(reopened, live, input)
		}
		receipt := &harnessTurnReceipt{runId: runId, agentId: agentId}
		receipt.takeRender([]*harnessSessionNode{reopened, input}, live, request,
			&protocol.CallContext{RequestSha256: make([]byte, sha256.Size), Exact: exact})
		return receipt
	}
	if receipt := take(nil); receipt.context == nil || receipt.sentSha256 != sent || receipt.store != native ||
		receipt.vault != vault {
		t.Fatal("a reopened path of the writer's own nodes with a whole part was not taken")
	}
	refusals := map[string]func(reopened *harnessSessionNode, live []*SessionRenderNode, input *harnessSessionNode){
		"another writer's node": func(reopened *harnessSessionNode, _ []*SessionRenderNode, _ *harnessSessionNode) {
			reopened.node.recorded = nil
		},
		"another vault's node": func(reopened *harnessSessionNode, _ []*SessionRenderNode, _ *harnessSessionNode) {
			reopened.node.archivedLogId = NewId()
		},
		"untrusted authorship": func(reopened *harnessSessionNode, _ []*SessionRenderNode, _ *harnessSessionNode) {
			reopened.node.untrustedAccounting = true
		},
		"another run's node": func(reopened *harnessSessionNode, _ []*SessionRenderNode, _ *harnessSessionNode) {
			reopened.node.RunId = NewId()
		},
		"no archive": func(reopened *harnessSessionNode, _ []*SessionRenderNode, _ *harnessSessionNode) {
			reopened.node.archived = nil
		},
		"another journal's node": func(reopened *harnessSessionNode, _ []*SessionRenderNode, _ *harnessSessionNode) {
			reopened.native = &SessionJournal{}
			reopened.journaled.Entry = &RecordEntryRef{LogId: vault, EntryId: NewId(), Seq: 2,
				Leaf: sha256.Sum256([]byte("leaf")), Commitment: sha256.Sum256([]byte("commitment"))}
		},
		"another agent's input": func(_ *harnessSessionNode, _ []*SessionRenderNode, input *harnessSessionNode) {
			input.node.AgentId = NewId()
		},
		"a live item not its recorded form": func(reopened *harnessSessionNode, live []*SessionRenderNode, _ *harnessSessionNode) {
			edited, err := SessionHarnessEntryWithTrust(NewHarnessPiMessageEntry(reopened.node.Entry.Id(), "",
				time.UnixMilli(1_800_000_000_000), NewHarnessPiUserMessage(long[:len(long)-2]+"!\n", nil, 1_800_000_000_000)), false, "").Json()
			if err != nil {
				t.Fatal(err)
			}
			live[0] = &SessionRenderNode{NodeId: live[0].NodeId, Item: edited}
		},
		"a changed item with no marker": func(reopened *harnessSessionNode, _ []*SessionRenderNode, _ *harnessSessionNode) {
			reopened.journaled.Item = []byte(`{"text":"[REDACTED:github-pat:00000000]"}`)
		},
		"another writer's node with a marker": func(reopened *harnessSessionNode, _ []*SessionRenderNode, _ *harnessSessionNode) {
			reopened.journaled.Redactions, reopened.node.recorded = 1, nil
		},
		"references without their parts": func(reopened *harnessSessionNode, _ []*SessionRenderNode, _ *harnessSessionNode) {
			// a same_as node as this journal holds it
			reopened.journaled.Parts = nil
		},
	}
	for _, exact = range []bool{true, false} {
		for name, change := range refusals {
			if receipt := take(change); receipt.context != nil {
				t.Fatalf("%s, exact %t: the receipt took the render", name, exact)
			}
		}
	}
	// a marked node is taken over a context that says it is not exact, and only with each of its parts kept
	for _, marked := range []struct {
		exact, omitted, taken bool
	}{{taken: true}, {exact: true}, {omitted: true}} {
		exact = marked.exact
		receipt := take(func(reopened *harnessSessionNode, live []*SessionRenderNode, _ *harnessSessionNode) {
			reopened.journaled.Redactions = 1
			reopened.journaled.Parts[0].Omitted = marked.omitted
			live[0] = &SessionRenderNode{NodeId: live[0].NodeId, Item: []byte(`{"type":"what the model read"}`)}
		})
		if taken := receipt.context != nil; taken != marked.taken {
			t.Fatalf("a redacted node under exact %t with an omitted part %t: taken %t", marked.exact, marked.omitted, taken)
		}
	}
}

// A path is taken whether its nodes are sealed, read back or still in the spool, by the whole path's rule and by the one that goes node by
// node, and its vault is the one that a node names. A node that is neither sealed nor waiting, or an input read back, is not taken.
func TestHarnessTurnReceiptTakesAPathInTheSpool(t *testing.T) {
	runId, agentId, vault := NewId(), NewId(), NewId()
	native := &SessionJournal{record: &SidecarRecord{writer: &recordWriter{}}}
	request := &InferRequest{Model: testHarnessResponseModel, RunId: &runId}
	kinds := []string{"read back", "sealed", "waiting", "neither"}
	for at := range len(kinds) * len(kinds) * len(kinds) {
		names := []string{kinds[at%4], kinds[at/4%4], kinds[at/16]}
		path, live, owner := []*harnessSessionNode{}, []*SessionRenderNode{}, &harnessPathOwner{}
		for i, name := range names {
			journal := native
			if name == "read back" {
				journal = nil
			}
			held, item := testHarnessReceiptPathNode(t, runId, agentId, vault, journal, "a note on "+name)
			if name == "waiting" || name == "neither" {
				held.journaled.Entry, held.journaled.isSpooled = nil, name == "waiting"
			}
			shape, err := held.shapeOf()
			if err != nil {
				t.Fatal(err)
			}
			owner.add(i == 0, held, shape)
			path, live = append(path, held), append(live, item)
		}
		wantTaken := !slices.Contains(names, "neither") && names[2] != "read back"
		wantVault := vault
		if !slices.Contains(names, "read back") && !slices.Contains(names, "sealed") {
			wantVault = Id{}
		}
		receipt := &harnessTurnReceipt{runId: runId, agentId: agentId}
		receipt.takeRender(path, live, request, &protocol.CallContext{RequestSha256: make([]byte, sha256.Size), Exact: true})
		if taken := receipt.context != nil; taken != wantTaken || taken && (receipt.vault != wantVault || receipt.inputWaits != (names[2] == "waiting")) {
			t.Errorf("%q: taken %t in vault %s", names, taken, receipt.vault)
		}
		if taken := !owner.broken && owner.runId == runId && owner.agentId == agentId && owner.native == path[2].native; taken != wantTaken ||
			taken && owner.vault != wantVault {
			t.Errorf("%q, node by node: taken %t in vault %s", names, taken, owner.vault)
		}
	}
}
