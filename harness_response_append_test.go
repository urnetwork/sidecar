//go:build !ios_extension && !sidecar_http && !js

// Attributes a checked assistant through one native append in an isolated signed record and session journal.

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
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A completion that cannot provide an assistant to the fixture append.
var errTestHarnessAssistantAppendRefused = errors.New("the occurrence has no assistant to append")

// Only the named ordinary output index fails. The real session journal owns all other operations.
type testHarnessAssistantIndexFault struct {
	SidecarStore
	name    string
	failure error
	calls   int
}

// Fails the one output path armed by the real writer's signed return.
func (self *testHarnessAssistantIndexFault) Create(name string) (SidecarStoreWriter, error) {
	if self.name != "" && name == self.name {
		self.calls++
		return nil, self.failure
	}
	return self.SidecarStore.Create(name)
}

// The fixture's observation of one invocation and its actual native writer result.
type testHarnessAssistantWrite struct {
	key  string
	body *protocol.SessionEntryBody
	ref  *RecordEntryRef
}

// Observes assistant appends in a fixture with no background record pump.
type testHarnessAssistantWriter struct {
	*SidecarRecord
	index     *testHarnessAssistantIndexFault
	failIndex bool
	writes    []*testHarnessAssistantWrite
}

// Sits between the session journal and the existing native writer.
func (self *testHarnessAssistantWriter) Writer() RecordWriter {
	return self
}

// Counts the actual assistant call and targets the index only after the native writer returns a signed reference.
func (self *testHarnessAssistantWriter) Append(draft *RecordDraft) ([]*RecordEntryRef, error) {
	var observed *testHarnessAssistantWrite
	if body, ok := draft.Body.(*protocol.SessionEntryBody); draft.Kind == RecordKindSessionEntry && ok {
		entry := &HarnessPiEntry{}
		if json.Unmarshal(body.GetItem(), entry) == nil {
			if message := entry.Message(); message != nil && message.Role() == HarnessPiRoleAssistant {
				observed = &testHarnessAssistantWrite{key: entry.Id(), body: proto.Clone(body).(*protocol.SessionEntryBody)}
				self.writes = append(self.writes, observed)
			}
		}
	}
	refs, err := self.SidecarRecord.Writer().Append(draft)
	if observed != nil && err == nil && len(refs) == 1 && refs[0] != nil {
		ref := *refs[0]
		observed.ref = &ref
		if self.failIndex && !ref.Spooled && ref.Seq != 0 {
			self.index.name = testHarnessAssistantIndexName(*draft.RunId, observed.key)
		}
	}
	return refs, err
}

// The ordinary index for the exact Pi key emitted by the native writer call.
func testHarnessAssistantIndexName(runId Id, key string) string {
	return sessionJournalRunDirectory(runId) + sessionJournalNodePrefix + hex.EncodeToString([]byte(key))
}

// Holds separate native memory stores under one fresh fixture run and a fixture-only signed vault.
type testHarnessAssistantAppendWorld struct {
	*testHarnessResponseWorld
	runs             *RunStore
	localStore       SidecarStore
	recordStore      SidecarStore
	recordWorld      *testRecordBodyWorld
	sessions         *SessionJournal
	writer           *testHarnessAssistantWriter
	index            *testHarnessAssistantIndexFault
	signingLocked    bool
	refusedSignCalls int
}

// Seeds the Harness's real system and input nodes with the same signed writer used for the eventual response.
func newTestHarnessAssistantAppendWorld(t *testing.T, withSpool bool) *testHarnessAssistantAppendWorld {
	t.Helper()
	infer, policy, _ := testInferHarnessStrengthCheck(t)
	host := &Sidecar{log: NewNoopLogger()}
	registration := newSidecarComputeRegistration(computeInferComponentName, func(_ *Sidecar) (*sidecarInfer, error) {
		return &sidecarInfer{router: infer.router}, nil
	}, nil)
	host.compute.Store(newSidecarComputeComponents(host, []*sidecarComputeRegistration{registration}))
	t.Cleanup(host.closeComputeComponents)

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
	world := &testHarnessAssistantAppendWorld{runs: runs, localStore: localStore, recordStore: recordStore,
		recordWorld: newTestRecordBodyWorld(), index: &testHarnessAssistantIndexFault{SidecarStore: sessionStore,
			failure: errors.New("synthetic assistant index failure")}}
	clock := newHarnessTestClock()
	ingest := DefaultSidecarSettings().Ingest
	var spool *Spool
	if withSpool {
		spool, err = NewSpool(localStore, ingest)
		if err != nil {
			t.Fatal(err)
		}
	}
	record := world.recordWorld.recordWith(t, recordStore, func(args *SidecarRecordArgs) {
		args.Clock = clock
		args.Runs = sessionGatewayRunStore{runs: runs}
		if spool != nil {
			args.Spool = spool
			sign := args.Sign
			args.Sign = func(purpose string, signedType bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
				if world.signingLocked {
					world.refusedSignCalls++
					return nil, ErrSidecarStoreLocked
				}
				return sign(purpose, signedType, body, agentId)
			}
		}
	})
	world.writer = &testHarnessAssistantWriter{SidecarRecord: record, index: world.index}
	redactor, err := NewRedactor(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	world.sessions, err = NewSessionJournal(&SessionJournalArgs{Record: world.writer, Store: world.index,
		Redactor: redactor, Clock: clock, Ingest: ingest})
	if err != nil {
		t.Fatal(err)
	}
	journal := newHarnessSessionJournal(func() (harnessSessionStore, error) { return world.sessions, nil })
	harness, err := NewHarness(&HarnessArgs{Router: &harnessSidecarRouter{sidecar: host}, Journal: journal, Runs: runs,
		Skill: &harnessTestSkill{text: "Answer briefly."}, Clock: clock, WorkspaceParent: t.TempDir(),
		Tools: map[string]*HarnessToolSpec{}, TurnHooks: map[string]HarnessTurnHook{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(harness.Close)
	budgetId := NewId()
	started, err := harness.NewAgent(t.Context(), &HarnessAgentSpec{Model: testHarnessResponseModel, Budget: &HarnessBudget{Id: budgetId}})
	if err != nil {
		t.Fatal(err)
	}
	agent := started.(*harnessAgent)
	input, err := agent.journalMessage(t.Context(), NewHarnessPiUserMessage(testHarnessResponsePrompt, nil, clock.Now().UnixMilli()), false, "")
	if err != nil {
		t.Fatal(err)
	}
	runId, agentId := agent.run.Id(), agent.Id()
	inputNodeId, _, ok := world.sessions.Node(runId, input.Id())
	if !ok {
		t.Fatal("the signed fixture's input did not index")
	}
	systemNodeId, _, ok := world.sessions.Node(runId, agent.systemNodeId)
	if !ok {
		t.Fatal("the signed fixture's system did not index")
	}
	world.testHarnessResponseWorld = &testHarnessResponseWorld{infer: infer, policy: policy, agent: agent, journal: journal,
		inputNodeId: inputNodeId, systemNodeId: systemNodeId,
		renderArgs: HarnessRenderArgs{RunId: runId, AgentId: &agentId, InputNodeId: input.Id(), SystemNodeId: agent.systemNodeId,
			Model: testHarnessResponseModel, Budget: &InferBudgetRef{Kind: InferBudgetHarness, Id: budgetId}}}
	return world
}

// Holds the originating typed request, its context and its scoped native parent through the one-shot occurrence.
type testHarnessAssistantAppendAttempt struct {
	agent      *harnessAgent
	store      *SessionJournal
	prepared   *harnessTurnCall
	occurrence *harnessResponseOccurrence
	context    *protocol.CallContext
	requestSha [sha256.Size]byte
	input      testHarnessAssistantAppendParent
	system     testHarnessAssistantAppendParent
	runId      Id
	agentId    Id
	vaultId    Id
}

// The identity of a retained node in the original native render.
type testHarnessAssistantAppendParent struct {
	key         string
	nodeId      Id
	chainSha256 [sha256.Size]byte
}

// Prepares exactly one native render while keeping its typed request and recorded context together.
func (self *testHarnessAssistantAppendWorld) prepareAppend(t *testing.T) *testHarnessAssistantAppendAttempt {
	t.Helper()
	args := self.renderArgs
	if self.agent.harness.journal != self.journal || args.RunId != self.agent.run.Id() || *args.AgentId != self.agent.Id() {
		t.Fatal("the fixture lost its actual native agent or run")
	}
	store, err := self.journal.store()
	if err != nil || store != self.sessions || self.sessions.record != self.writer {
		t.Fatalf("the fixture lost its originating native journal: %v", err)
	}
	selection, err := self.agent.harness.modelEntry(t.Context(), args.Model)
	if err != nil || selection == nil || selection.Entry == nil || selection.Name != args.Model || !selection.Entry.matchesPolicyModel() {
		t.Fatalf("the prepared call lost its signed model: %v", err)
	}
	attempt := &testHarnessAssistantAppendAttempt{agent: self.agent, store: self.sessions,
		occurrence: newHarnessResponseOccurrence(), runId: args.RunId, agentId: *args.AgentId, vaultId: self.recordWorld.auth.logId}
	func() {
		self.journal.stateLock.Lock()
		defer self.journal.stateLock.Unlock()
		run := self.journal.runs[args.RunId]
		path, err := self.journal.pathWithLock(args.RunId, args.InputNodeId)
		if err != nil || run == nil || len(path) == 0 {
			t.Fatalf("the originating native path was unavailable: %v", err)
		}
		for _, node := range path {
			key := node.node.Entry.Id()
			if run.keyNodes[key] != node || node.node.RunId != args.RunId || node.node.AgentId != *args.AgentId || node.node.ParentRunId != nil {
				t.Fatal("the fixture render crossed native run or agent scope")
			}
			parent := testHarnessAssistantAppendParent{key: key, nodeId: node.journaled.NodeId, chainSha256: node.journaled.ChainSha256}
			switch key {
			case args.InputNodeId:
				attempt.input = parent
			case args.SystemNodeId:
				attempt.system = parent
			}
		}
		if attempt.input.key == "" || attempt.system.key == "" {
			t.Fatal("the original input and system are not on the same path")
		}
	}()
	request, recorded, err := self.journal.render(context.Background(), &args, nil)
	if err != nil {
		t.Fatal(err)
	}
	attempt.prepared = &harnessTurnCall{request: request, selection: selection}
	attempt.context = proto.Clone(recorded).(*protocol.CallContext)
	attempt.requestSha, err = SessionRequestSha256Of(attempt.prepared.request)
	if err != nil || !attempt.context.GetExact() || !bytes.Equal(attempt.context.GetInputNodeId(), attempt.input.nodeId.Bytes()) ||
		!bytes.Equal(attempt.context.GetSystemNodeId(), attempt.system.nodeId.Bytes()) ||
		!bytes.Equal(attempt.context.GetRequestSha256(), attempt.requestSha[:]) || !attempt.scopedParentsMatch() {
		t.Fatalf("the retained request and exact native context diverged: %v", err)
	}
	var params InferRequest
	if err := json.Unmarshal(attempt.context.GetParams(), &params); err != nil || params.Model != args.Model ||
		params.RunId == nil || *params.RunId != attempt.runId || params.AgentId == nil || *params.AgentId != attempt.agentId ||
		params.Budget == nil || *params.Budget != *args.Budget {
		t.Fatalf("the recorded call lost its typed render parameters: %v", err)
	}
	return attempt
}

// The pinned store still recognizes the exact scoped input and system.
func (self *testHarnessAssistantAppendAttempt) scopedParentsMatch() bool {
	for _, parent := range []testHarnessAssistantAppendParent{self.input, self.system} {
		id, chain, ok := self.store.Node(self.runId, parent.key)
		if !ok || id != parent.nodeId || chain != parent.chainSha256 {
			return false
		}
	}
	return true
}

// Passes the original typed request to the collector's actual bound opener.
func (self *testHarnessAssistantAppendAttempt) open(t *testing.T, receive func(*InferEvent)) *harnessResponseCompletion {
	t.Helper()
	hash, err := SessionRequestSha256Of(self.prepared.request)
	if err != nil || hash != self.requestSha {
		t.Fatalf("the prepared request changed before opening: %v", err)
	}
	accepted, completion, err := self.occurrence.openAssistant(t.Context(), self.agent, self.prepared,
		testHarnessResponseActivity, testHarnessAssistantLimits(), receive)
	if err != nil || !accepted || completion == nil {
		t.Fatalf("the fixture open accepted %t, completion %v, error %v", accepted, completion, err)
	}
	return completion
}

// The exact native returned output with the owned originating context and raw usage.
type testHarnessAssistantAssociation struct {
	context *protocol.CallContext
	written *SessionJournaled
	usage   *InferUsage
}

// Takes the genuine response once and invokes the ordinary native journal for one node.
func (self *testHarnessAssistantAppendAttempt) append(ctx context.Context, completion *harnessResponseCompletion) (*testHarnessAssistantAssociation, error) {
	evidence := self.occurrence.take(completion)
	if evidence == nil || evidence.assistant == nil || evidence.assistant.message == nil || evidence.terminal == nil ||
		evidence.terminal.Kind != InferEventEnd || !self.scopedParentsMatch() {
		return nil, errTestHarnessAssistantAppendRefused
	}
	marks, err := self.agent.run.Marks()
	if err != nil {
		marks = harnessMarkAll
	}
	entry := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), self.input.key, self.agent.harness.clock.Now(), evidence.assistant.message)
	run, node, err := SessionNodeOfHarness(&HarnessJournalNode{RunId: self.runId, AgentId: self.agentId, Entry: entry,
		Marks: marks, Tainted: self.agent.run.Tainted()}, nil)
	if err != nil {
		return nil, err
	}
	canonical, err := CanonicalJson(node.Item)
	if err != nil {
		return nil, err
	}
	written, err := self.store.Journal(ctx, run, node)
	if err != nil {
		return nil, err
	}
	if len(written) != 1 || written[0] == nil {
		return nil, nil
	}
	output := written[0]
	if output.Key != entry.Id() || output.NodeId == (Id{}) || output.Entry == nil || output.Entry.Spooled ||
		output.Entry.LogId != self.vaultId || output.Entry.Seq == 0 || output.Redactions != 0 || output.Stubs != 0 ||
		output.SameAs != nil || len(output.Parts) != 0 || !bytes.Equal(output.Item, canonical) {
		return nil, nil
	}
	callContext := proto.Clone(self.context).(*protocol.CallContext)
	callContext.OutputNodeIds = [][]byte{output.NodeId.Bytes()}
	return &testHarnessAssistantAssociation{context: callContext, written: output, usage: evidence.usage}, nil
}

// Checks the exact checked requests at the actual synthetic provider boundary.
func (self *testHarnessAssistantAppendWorld) checkCalls(t *testing.T, attempts ...*testHarnessAssistantAppendAttempt) {
	t.Helper()
	calls := self.infer.direct.called()
	if len(calls) != len(attempts) || self.infer.dispatched() != len(attempts) {
		t.Fatalf("the accepted attempts dispatched %d direct and %d total calls", len(calls), self.infer.dispatched())
	}
	for i, call := range calls {
		attempt := attempts[i]
		if call.Request != attempt.prepared.request || call.Name != testHarnessResponseModel || call.Policy != self.policy ||
			!call.Entry.matchesPolicyModel() || call.Entry.Remote.ProviderModelId != "test/model-35b" ||
			call.Request.RunId == nil || *call.Request.RunId != attempt.runId || call.Request.AgentId == nil ||
			*call.Request.AgentId != attempt.agentId {
			t.Fatalf("provider call %d lost the originating request or its verified scope", i)
		}
		sha, err := SessionRequestSha256Of(call.Request)
		if err != nil || sha != attempt.requestSha || !bytes.Equal(sha[:], attempt.context.GetRequestSha256()) {
			t.Fatalf("provider call %d disagreed with the originating context: %v", i, err)
		}
	}
}

// Reads the writer head from a fresh chain store on the same memory record directory.
func (self *testHarnessAssistantAppendWorld) head(t *testing.T) RecordChainHead {
	t.Helper()
	chain := NewRecordChainStore(self.recordStore, self.recordWorld.writerId)
	head, err := chain.Head(self.recordWorld.auth.logId)
	if err != nil {
		t.Fatal(err)
	}
	return head
}

// One record verified by reading its signed header and committed body from the fixture's pending journal.
type testHarnessAssistantSignedRow struct {
	ref    RecordEntryRef
	header *protocol.RecordHeader
	body   *protocol.SessionEntryBody
	entry  *HarnessPiEntry
}

// Reads and checks the actual sealed entries independently of both the append result and session index.
func (self *testHarnessAssistantAppendWorld) signedRows(t *testing.T) map[string]*testHarnessAssistantSignedRow {
	t.Helper()
	writerId, vaultId := self.recordWorld.writerId, self.recordWorld.auth.logId
	chain := NewRecordChainStore(self.recordStore, writerId)
	pending, err := chain.Pending(vaultId)
	defer func() {
		for _, entry := range pending {
			entry.Clear()
		}
	}()
	if err != nil {
		t.Fatal(err)
	}
	keyRows := map[string]*testHarnessAssistantSignedRow{}
	nodeRows := map[Id]*testHarnessAssistantSignedRow{}
	var previous [sha256.Size]byte
	for i, entry := range pending {
		stored, signed, err := recordSignedHeader(entry.Signed)
		if err != nil {
			t.Fatal(err)
		}
		header := stored.Header
		if err := bridge.VerifySigned(signed, RecordEntryPurpose, bridge.SignedType_SIGNED_RECORD_HEADER,
			bridge.SignedKeyAlgSigning, self.recordWorld.auth.publicKey); err != nil {
			t.Fatalf("record %d failed the fixture writer signature: %v", i+1, err)
		}
		if max(entry.Version, recordEntryVersion) != recordEntryVersion || !bytes.Equal(signed.GetSignerId(), writerId.Bytes()) ||
			!bytes.Equal(header.GetWriterSidecarId(), writerId.Bytes()) || !bytes.Equal(header.GetLogId(), vaultId.Bytes()) ||
			!bytes.Equal(header.GetEntryId(), entry.EntryId.Bytes()) || !bytes.Equal(header.GetRunId(), self.renderArgs.RunId.Bytes()) ||
			!bytes.Equal(header.GetAgentId(), self.renderArgs.AgentId.Bytes()) || RecordKind(header.GetKind()) != RecordKindSessionEntry ||
			RecordSource(header.GetSource()) != RecordSourceObserved || RecordAgentSource(header.GetAgentSource()) != RecordAgentSourceAsserted ||
			header.GetPolicyVersion() != self.recordWorld.auth.Pin().GetVersion() || entry.Seq != uint64(i+1) || header.GetSeq() != entry.Seq ||
			stored.LeafHash() != entry.Leaf || !bytes.Equal(header.GetPrevSha256(), previous[:]) {
			t.Fatalf("record %d lost its signed scope or writer predecessor", i+1)
		}
		previous = entry.Leaf
		decoded, err := RecordOpen(stored, entry.SealedBody, entry.Key, entry.Salt)
		if err != nil {
			t.Fatalf("record %d failed its committed-body check: %v", i+1, err)
		}
		body := &protocol.SessionEntryBody{}
		err = proto.Unmarshal(decoded, body)
		clear(decoded)
		if err != nil {
			t.Fatal(err)
		}
		pi := &HarnessPiEntry{}
		if err := json.Unmarshal(body.GetItem(), pi); err != nil {
			t.Fatalf("record %d is missing its inline Pi item: %v", i+1, err)
		}
		if SessionNodeType(body.GetType()) != SessionNodeTypeOfPi(pi.Type()) {
			t.Fatalf("record %d names a different session node type from its Pi item", i+1)
		}
		if len(body.GetNodeId()) != recordIdByteCount || len(body.GetParentRunId()) != 0 ||
			(len(body.GetParentNodeId()) != 0 && len(body.GetParentNodeId()) != recordIdByteCount) ||
			pi.Id() == "" || keyRows[pi.Id()] != nil {
			t.Fatalf("record %d has a malformed or duplicate fixture node", i+1)
		}
		nodeId := Id(body.GetNodeId())
		if nodeRows[nodeId] != nil {
			t.Fatalf("record %d reused a native node id", i+1)
		}
		parentKey, hasParentKey := pi.ParentId()
		args := &SessionNodeCheckArgs{}
		if len(body.GetParentNodeId()) != 0 {
			parent := nodeRows[Id(body.GetParentNodeId())]
			if parent == nil || !hasParentKey || parent.entry.Id() != parentKey {
				t.Fatalf("record %d has different Pi and session parents", i+1)
			}
			args.ParentChainSha256 = parent.body.GetChainSha256()
		} else if hasParentKey {
			t.Fatalf("record %d has a Pi parent on a root session node", i+1)
		}
		if err := SessionNodeCheck(body, args); err != nil {
			t.Fatalf("record %d failed the native session chain check: %v", i+1, err)
		}
		row := &testHarnessAssistantSignedRow{header: header, body: body, entry: pi,
			ref: RecordEntryRef{LogId: entry.LogId, EntryId: entry.EntryId, Seq: entry.Seq,
				Leaf: entry.Leaf, Commitment: [sha256.Size]byte(header.GetBodyCommitment())}}
		keyRows[pi.Id()], nodeRows[nodeId] = row, row
	}
	return keyRows
}

// Opens a new ordinary index reader on the exact same store without retaining the Harness's cached nodes.
func (self *testHarnessAssistantAppendWorld) freshIndex(t *testing.T) *SessionJournal {
	t.Helper()
	index, err := NewSessionJournal(&SessionJournalArgs{Record: self.writer, Store: self.index.SidecarStore,
		Redactor: self.sessions.redactor, Clock: self.sessions.clock, Ingest: self.sessions.ingest})
	if err != nil {
		t.Fatal(err)
	}
	return index
}

// Checks the ordinary index's scoped node ID and exact persisted metadata.
func testHarnessAssistantCheckIndex(t *testing.T, index *SessionJournal, runId Id, key string, body *protocol.SessionEntryBody) {
	t.Helper()
	nodeId, chain, ok := index.Node(runId, key)
	if !ok || !bytes.Equal(nodeId.Bytes(), body.GetNodeId()) || !bytes.Equal(chain[:], body.GetChainSha256()) {
		t.Fatal("the ordinary index disagrees with the observed native output")
	}
	state, err := index.readState(testHarnessAssistantIndexName(runId, key))
	if err != nil {
		t.Fatal(err)
	}
	var metadata sessionJournalNodeState
	if err := json.Unmarshal(state, &metadata); err != nil || metadata.Version != sessionJournalStateVersion || metadata.Key != key ||
		metadata.NodeId != nodeId || !bytes.Equal(metadata.ItemSha256, body.GetItemSha256()) ||
		!bytes.Equal(metadata.ChainSha256, body.GetChainSha256()) || metadata.SameAs {
		t.Fatalf("the persisted output index lost the observed native metadata: %v", err)
	}
}

// Requires one observed append with one signed output and the originally accepted session parent.
func (self *testHarnessAssistantAppendWorld) checkSignedOutput(t *testing.T, attempt *testHarnessAssistantAppendAttempt,
	beforeHead RecordChainHead, rows map[string]*testHarnessAssistantSignedRow) *testHarnessAssistantSignedRow {
	t.Helper()
	if len(self.writer.writes) != 1 {
		t.Fatalf("the real writer observed %d assistant appends", len(self.writer.writes))
	}
	write := self.writer.writes[0]
	output, parent, system := rows[write.key], rows[attempt.input.key], rows[attempt.system.key]
	if write.ref == nil || output == nil || parent == nil || system == nil ||
		!bytes.Equal(parent.body.GetNodeId(), attempt.input.nodeId.Bytes()) ||
		!bytes.Equal(parent.body.GetChainSha256(), attempt.input.chainSha256[:]) ||
		!bytes.Equal(system.body.GetNodeId(), attempt.system.nodeId.Bytes()) ||
		!bytes.Equal(system.body.GetChainSha256(), attempt.system.chainSha256[:]) ||
		!bytes.Equal(output.body.GetParentNodeId(), attempt.input.nodeId.Bytes()) || *write.ref != output.ref ||
		!proto.Equal(write.body, output.body) || output.ref.Seq != beforeHead.Seq+1 ||
		!bytes.Equal(output.header.GetPrevSha256(), beforeHead.Leaf[:]) ||
		self.head(t) != (RecordChainHead{Seq: output.ref.Seq, Leaf: output.ref.Leaf}) {
		t.Fatal("the signed output did not match the actual append and the originating input/system scope")
	}
	itemSha := sha256.Sum256(output.body.GetItem())
	key, ok := output.entry.ParentId()
	if !ok || key != attempt.input.key || !bytes.Equal(itemSha[:], output.body.GetItemSha256()) ||
		uint64(len(rows)) != beforeHead.Seq+1 {
		t.Fatal("the signed output lost its Pi parent, item digest, or sole new record occurrence")
	}
	return output
}

// Associates the exact A response after a later render, and preserves the original input under a different writer tip.
func TestHarnessCollectedAssistantAppendsOnlyItsCheckedResponse(t *testing.T) {
	world := newTestHarnessAssistantAppendWorld(t, false)
	ctx := t.Context()
	callA, callB := world.prepareAppend(t), world.prepareAppend(t)
	if callA.prepared.request == callB.prepared.request || callA.requestSha != callB.requestSha ||
		callA.input != callB.input || callA.system != callB.system || !proto.Equal(callA.context, callB.context) {
		t.Fatal("the two opens need distinct typed requests from the same retained context")
	}
	const answer = "the same short answer"
	usageA, usageB := InferUsage{InputTokens: 21, OutputTokens: 2}, InferUsage{InputTokens: 21, OutputTokens: 7}
	open := func(call *testHarnessAssistantAppendAttempt, usage *InferUsage, firstArgument string, secondArgument string) *harnessResponseCompletion {
		world.infer.direct.script = testHarnessAssistantScript([]*InferEvent{
			{Kind: InferEventText, Text: answer},
			{Kind: InferEventToolCallEnd, ToolCall: &InferToolCall{Id: "first", Name: "fixture_tool", Arguments: firstArgument}},
			{Kind: InferEventToolCallEnd, ToolCall: &InferToolCall{Id: "second", Name: "fixture_tool", Arguments: secondArgument}},
			{Kind: InferEventUsage, Usage: usage},
		}, nil)
		return call.open(t, nil)
	}
	tokenA := open(callA, &usageA, `{"color":"red"}`, `{"shade":"light"}`)
	tokenB := open(callB, &usageB, `{"color":"blue"}`, `{"shade":"dark"}`)
	beforeSwaps := world.head(t)
	for _, swapped := range []struct {
		call  *testHarnessAssistantAppendAttempt
		token *harnessResponseCompletion
	}{{call: callA, token: tokenB}, {call: callB, token: tokenA}} {
		association, err := swapped.call.append(ctx, swapped.token)
		if association != nil || !errors.Is(err, errTestHarnessAssistantAppendRefused) {
			t.Fatal("a different accepted occurrence supplied the assistant")
		}
	}
	copiedToken := *tokenA
	if association, err := callA.append(ctx, &copiedToken); association != nil || !errors.Is(err, errTestHarnessAssistantAppendRefused) ||
		len(world.writer.writes) != 0 || world.head(t) != beforeSwaps {
		t.Fatal("a wrong or copied completion reached the real writer")
	}

	const promptC = "Name a shape instead."
	newInput, err := world.agent.journalMessage(ctx,
		NewHarnessPiUserMessage(promptC, nil, world.agent.harness.clock.Now().UnixMilli()), false, "")
	if err != nil {
		t.Fatal(err)
	}
	argsC := world.renderArgs
	argsC.InputNodeId = newInput.Id()
	requestC, err := world.journal.Render(ctx, &argsC)
	if err != nil {
		t.Fatal(err)
	}
	shaC, err := SessionRequestSha256Of(requestC)
	if err != nil {
		t.Fatal(err)
	}
	inputCId, _, ok := world.sessions.Node(callA.runId, newInput.Id())
	contextC := world.journal.callContext(callA.runId)
	if !ok || inputCId == callA.input.nodeId || shaC == callA.requestSha || contextC == nil || !contextC.GetExact() ||
		!bytes.Equal(contextC.GetInputNodeId(), inputCId.Bytes()) || !bytes.Equal(contextC.GetRequestSha256(), shaC[:]) ||
		len(requestC.Messages) == 0 || requestC.Messages[len(requestC.Messages)-1].Text() != promptC {
		t.Fatal("the later ordinary render did not replace the cached input and request")
	}
	contextC = proto.Clone(contextC).(*protocol.CallContext)
	if err := world.agent.run.Mark(ctx, HarnessMarkPrivate); err != nil {
		t.Fatal(err)
	}
	if err := world.agent.run.Taint(ctx, RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	run, err := world.runs.Get(callA.runId)
	if err != nil || run == nil || !run.Tainted || HarnessMarkOf(run.Marks) != HarnessMarkPrivate {
		t.Fatalf("the fixture run's source marks and taint did not persist: %v", err)
	}
	beforeAppend := world.head(t)
	association, err := callA.append(ctx, tokenA)
	if err != nil || association == nil {
		t.Fatalf("the correct accepted occurrence did not associate its native output: %v", err)
	}
	rows := world.signedRows(t)
	output := world.checkSignedOutput(t, callA, beforeAppend, rows)
	rowC := rows[newInput.Id()]
	if rowC == nil || rowC.ref.Seq != beforeAppend.Seq || rowC.ref.Leaf != beforeAppend.Leaf ||
		output.body.GetMarks() != uint32(HarnessMarkPrivate) || output.header.GetTainted() != run.Tainted {
		t.Fatal("the signed output lost the current run marks, taint or separate writer predecessor")
	}
	message := output.entry.Message()
	if message == nil || message.Role() != HarnessPiRoleAssistant || message.Model() != testHarnessResponseModel ||
		message.Text() != answer || message.StopReason() != HarnessPiStopToolUse || message.Field(harnessResponseUsageMember) != nil {
		t.Fatal("the record did not hold the actual assistant and terminal disposition")
	}
	if usage := message.Usage(); usage == nil || usage.Input != int64(usageA.InputTokens) || usage.Output != int64(usageA.OutputTokens) ||
		association.usage == nil || *association.usage != usageA {
		t.Fatal("the stored Pi usage or owned usage came from the other call")
	}
	if calls := message.ToolCalls(); len(calls) != 2 || calls[0].Id != "first" || calls[0].Name != "fixture_tool" ||
		string(calls[0].Arguments) != `{"color":"red"}` || calls[1].Id != "second" || calls[1].Name != "fixture_tool" ||
		string(calls[1].Arguments) != `{"shade":"light"}` {
		t.Fatal("the stored assistant lost the originating ordered tool arguments")
	}
	written := association.written
	if written.Key != output.entry.Id() || !bytes.Equal(written.NodeId.Bytes(), output.body.GetNodeId()) || *written.Entry != output.ref ||
		!bytes.Equal(written.Item, output.body.GetItem()) || !bytes.Equal(written.ItemSha256[:], output.body.GetItemSha256()) ||
		!bytes.Equal(written.ChainSha256[:], output.body.GetChainSha256()) {
		t.Fatal("the receipt did not come from the exact signed native output")
	}
	wantContext := proto.Clone(callA.context).(*protocol.CallContext)
	wantContext.OutputNodeIds = [][]byte{output.body.GetNodeId()}
	if !proto.Equal(association.context, wantContext) || len(callA.context.GetOutputNodeIds()) != 0 ||
		!proto.Equal(world.journal.callContext(callA.runId), contextC) {
		t.Fatal("the response lost the original context or changed the later render cache")
	}
	world.agent.stateLock.Lock()
	leaf := world.agent.leafNodeId
	world.agent.stateLock.Unlock()
	if leaf != newInput.Id() {
		t.Fatal("the fixture append advanced the Harness's warm leaf")
	}
	testHarnessAssistantCheckIndex(t, world.freshIndex(t), callA.runId, written.Key, output.body)
	if other := callB.occurrence.take(tokenB); other == nil || other.assistant == nil || other.assistant.message == nil || other.usage == nil || *other.usage != usageB ||
		other.assistant.message.Text() != answer || len(world.writer.writes) != 1 {
		t.Fatal("the other accepted completion was consumed or appended by the association")
	}
	world.checkCalls(t, callA, callB)
}

// Finds the real signed assistant after an exact post-append index failure, with no association or reappend.
func TestHarnessCollectedAssistantLeavesIndexFailureAmbiguous(t *testing.T) {
	world := newTestHarnessAssistantAppendWorld(t, false)
	world.writer.failIndex = true
	attempt := world.prepareAppend(t)
	world.infer.direct.script = testHarnessAssistantScript([]*InferEvent{{Kind: InferEventText, Text: "one committed fixture answer"}}, nil)
	token := attempt.open(t, nil)
	beforeHead := world.head(t)
	prefix := sessionJournalRunDirectory(attempt.runId) + sessionJournalNodePrefix
	beforeIndexes, err := world.index.List(prefix)
	if err != nil || len(beforeIndexes) == 0 {
		t.Fatalf("the fixture did not have a readable ordinary index: %v", err)
	}
	association, err := attempt.append(t.Context(), token)
	if association != nil || !errors.Is(err, world.index.failure) || world.index.calls != 1 {
		t.Fatalf("the exact post-append index failure returned receipt %t or error %v", association != nil, err)
	}
	rows := world.signedRows(t)
	output := world.checkSignedOutput(t, attempt, beforeHead, rows)
	outputKey := output.entry.Id()
	if output.entry.Message().Text() != "one committed fixture answer" || world.index.name != testHarnessAssistantIndexName(attempt.runId, outputKey) {
		t.Fatal("the index fault did not follow the checked response's actual signed append")
	}
	cold := world.freshIndex(t)
	testHarnessAssistantCheckIndex(t, cold, attempt.runId, attempt.input.key, rows[attempt.input.key].body)
	for _, index := range []*SessionJournal{world.sessions, cold} {
		if _, _, ok := index.Node(attempt.runId, outputKey); ok {
			t.Fatal("the rejected output index materialized")
		}
	}
	copyAttempt := *attempt
	if association, err := copyAttempt.append(t.Context(), token); association != nil || !errors.Is(err, errTestHarnessAssistantAppendRefused) ||
		len(world.writer.writes) != 1 || world.index.calls != 1 || world.head(t) != (RecordChainHead{Seq: output.ref.Seq, Leaf: output.ref.Leaf}) {
		t.Fatal("the consumed completion re-appended after the index error")
	}
	afterIndexes, err := world.index.List(prefix)
	if err != nil || !slices.Equal(beforeIndexes, afterIndexes) {
		t.Fatalf("the ordinary index changed across the failed append and repeated attempt: %v", err)
	}
	world.checkCalls(t, attempt)
}

// A genuine accepted provider failure has a Pi partial, which cannot append as an ordinary success.
func TestHarnessCollectedAssistantCannotAppendPartial(t *testing.T) {
	world := newTestHarnessAssistantAppendWorld(t, false)
	attempt := world.prepareAppend(t)
	const text = "only this partial answer"
	failure := &InferError{Code: InferErrorEngineFailed, Model: testHarnessResponseModel, Message: "synthetic provider failure"}
	world.infer.direct.script = testHarnessAssistantScript([]*InferEvent{{Kind: InferEventText, Text: text}}, failure)
	var observed []*InferEvent
	token := attempt.open(t, func(event *InferEvent) { observed = append(observed, event) })
	if !slices.Equal(testInferKinds(observed), []InferEventKind{InferEventStart, InferEventText, InferEventError}) ||
		testInferText(observed) != text || observed[2].Error == nil || *observed[2].Error != *failure {
		t.Fatal("the fixture did not receive the genuine streamed failure and partial")
	}
	state := attempt.occurrence.state
	state.stateLock.Lock()
	evidence := state.evidence
	hasPartial := evidence != nil && evidence.assistant != nil && evidence.assistant.message != nil &&
		evidence.assistant.message.Text() == text && evidence.assistant.message.StopReason() == HarnessPiStopError
	state.stateLock.Unlock()
	if !hasPartial {
		t.Fatal("the genuine completion did not own its Pi partial")
	}
	before := world.head(t)
	association, err := attempt.append(t.Context(), token)
	if association != nil || !errors.Is(err, errTestHarnessAssistantAppendRefused) ||
		len(world.writer.writes) != 0 || world.head(t) != before || uint64(len(world.signedRows(t))) != before.Seq ||
		attempt.occurrence.take(token) != nil {
		t.Fatal("the partial completion reached the native writer or remained consumable")
	}
	world.checkCalls(t, attempt)
}

// An ordinary signed and indexed response transformed by the session redactor supplies no exact association.
func TestHarnessCollectedAssistantDoesNotAttributeTransformedOutput(t *testing.T) {
	world := newTestHarnessAssistantAppendWorld(t, false)
	attempt := world.prepareAppend(t)
	// The synthetic sentinel from the session redaction fixture.
	sentinel := "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
	text := "fixture value " + sentinel
	world.infer.direct.script = testHarnessAssistantScript([]*InferEvent{{Kind: InferEventText, Text: text}}, nil)
	observedText := ""
	token := attempt.open(t, func(event *InferEvent) {
		if event.Kind == InferEventText {
			observedText += event.Text
		}
	})
	if observedText != text {
		t.Fatal("the checked stream did not deliver the synthetic redaction input")
	}
	before := world.head(t)
	association, err := attempt.append(t.Context(), token)
	if association != nil || err != nil {
		t.Fatalf("the transformed append returned receipt %t or error %v", association != nil, err)
	}
	output := world.checkSignedOutput(t, attempt, before, world.signedRows(t))
	message := output.entry.Message()
	if message == nil || output.body.GetRedactions() != 1 || bytes.Contains(output.body.GetItem(), []byte(sentinel)) ||
		!strings.Contains(message.Text(), "[REDACTED:github-pat:") {
		t.Fatal("the actual signed item did not apply the expected redaction")
	}
	testHarnessAssistantCheckIndex(t, world.freshIndex(t), attempt.runId, output.entry.Id(), output.body)
	after := world.head(t)
	if association, err := attempt.append(t.Context(), token); association != nil || !errors.Is(err, errTestHarnessAssistantAppendRefused) ||
		len(world.writer.writes) != 1 || world.head(t) != after {
		t.Fatal("the transformed response was re-appended")
	}
	world.checkCalls(t, attempt)
}

// A real unnamed spool return can leave a local index and still supplies no signed output association.
func TestHarnessCollectedAssistantDoesNotAttributeSpooledOutput(t *testing.T) {
	world := newTestHarnessAssistantAppendWorld(t, true)
	attempt := world.prepareAppend(t)
	world.infer.direct.script = testHarnessAssistantScript([]*InferEvent{{Kind: InferEventText, Text: "one waiting fixture answer"}}, nil)
	token := attempt.open(t, nil)
	ingest := world.sessions.ingest
	spoolBefore, err := NewSpool(world.localStore, ingest)
	if err != nil {
		t.Fatal(err)
	}
	before := world.head(t)
	world.signingLocked = true
	association, err := attempt.append(t.Context(), token)
	if association != nil || err != nil || len(world.writer.writes) != 1 || world.refusedSignCalls != 1 {
		t.Fatalf("the real spooled append returned receipt %t or error %v", association != nil, err)
	}
	write := world.writer.writes[0]
	spoolAfter, err := NewSpool(world.localStore, ingest)
	if err != nil {
		t.Fatal(err)
	}
	rows := world.signedRows(t)
	if write.ref == nil || *write.ref != (RecordEntryRef{Spooled: true}) || spoolAfter.ByteCount() <= spoolBefore.ByteCount() ||
		world.head(t) != before || uint64(len(rows)) != before.Seq || rows[write.key] != nil {
		t.Fatal("the real signer refusal did not leave exactly an unsigned waiting output")
	}
	testHarnessAssistantCheckIndex(t, world.freshIndex(t), attempt.runId, write.key, write.body)
	if association, err := attempt.append(t.Context(), token); association != nil || !errors.Is(err, errTestHarnessAssistantAppendRefused) ||
		len(world.writer.writes) != 1 || world.refusedSignCalls != 1 || world.head(t) != before {
		t.Fatal("the consumed spool completion re-appended")
	}
	saved, err := NewSpool(world.localStore, ingest)
	if err != nil || saved.ByteCount() != spoolAfter.ByteCount() {
		t.Fatalf("the consumed completion added another spool record: %v", err)
	}
	world.checkCalls(t, attempt)
}
