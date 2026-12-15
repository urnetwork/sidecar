//go:build !ios_extension && !sidecar_http && !js

// The signed system declarations describe the offered tools of a native start. The accepted list can also name a
// tool of its profile that was unavailable at the time.

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A registered local tool whose declaration the ordinary Guided selector omits.
type harnessInitialCeilingUnavailableTestTool struct {
	*harnessTestTool
}

// Reports that the registered tool is unavailable.
func (self *harnessInitialCeilingUnavailableTestTool) Available(context.Context) bool {
	return false
}

// One Harness and its native signed journal over isolated memory stores.
type testHarnessToolCeilingWorld struct {
	harness     *Harness
	router      *harnessScriptedRouter
	journal     *harnessSessionJournal
	session     *SessionJournal
	record      *SidecarRecord
	recordStore SidecarStore
	recordWorld *testRecordBodyWorld
}

// Builds the startup world before any agent or record is created. The caller can configure the fixture writer.
func newTestHarnessToolCeilingWorld(t *testing.T, toolSpecs map[string]*HarnessToolSpec,
	configure func(SidecarStore, *SidecarRecordArgs)) *testHarnessToolCeilingWorld {
	t.Helper()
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

	clock := newHarnessTestClock()
	recordWorld := newTestRecordBodyWorld()
	record := recordWorld.recordWith(t, recordStore, func(args *SidecarRecordArgs) {
		args.Clock = clock
		args.Runs = sessionGatewayRunStore{runs: runs}
		if configure != nil {
			configure(localStore, args)
		}
	})
	redactor, err := NewRedactor(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	session, err := NewSessionJournal(&SessionJournalArgs{Record: record, Store: sessionStore, Redactor: redactor,
		Clock: clock, Ingest: DefaultSidecarSettings().Ingest})
	if err != nil {
		t.Fatal(err)
	}
	journal := newHarnessSessionJournal(func() (harnessSessionStore, error) { return session, nil })
	router := newHarnessScriptedRouter(t)
	harness, err := NewHarness(&HarnessArgs{Router: router, Journal: journal, Runs: runs, Clock: clock,
		Skill: &harnessTestSkill{text: "Answer briefly."}, WorkspaceParent: t.TempDir(), Tools: toolSpecs,
		TurnHooks: map[string]HarnessTurnHook{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(harness.Close)
	return &testHarnessToolCeilingWorld{harness: harness, router: router, journal: journal, session: session,
		record: record, recordStore: recordStore, recordWorld: recordWorld}
}

// The independent readback helper scoped to the actual accepted agent and its fixture writer.
func (self *testHarnessToolCeilingWorld) readback(agent *harnessAgent) *testHarnessAssistantAppendWorld {
	runId, agentId := agent.Run().Id(), agent.Id()
	return &testHarnessAssistantAppendWorld{
		testHarnessResponseWorld: &testHarnessResponseWorld{
			renderArgs: HarnessRenderArgs{RunId: runId, AgentId: &agentId},
		},
		recordWorld: self.recordWorld,
		recordStore: self.recordStore,
	}
}

// Starts one ordinary agent and matches both original startup append results to an independent signed read.
func testHarnessSignedToolCeilingStart(t *testing.T, toolSpecs map[string]*HarnessToolSpec, ceiling []string) (*harnessAgent, []byte) {
	t.Helper()
	world := newTestHarnessToolCeilingWorld(t, toolSpecs, nil)
	started, err := world.harness.NewAgent(t.Context(), &HarnessAgentSpec{Model: harnessTestModel, Tools: slices.Clone(ceiling)})
	if err != nil {
		t.Fatal(err)
	}
	agent := started.(*harnessAgent)
	if got := agent.spec.Tools; !slices.Equal(got, ceiling) {
		t.Fatalf("accepted ceiling %v, want %v", got, ceiling)
	}
	if got := agent.toolSet.names; !slices.Equal(got, []string{"lookup"}) {
		t.Fatalf("selected tools %v, want only lookup", got)
	}
	if requests := world.router.made(); len(requests) != 0 {
		t.Fatalf("startup sent %d inference requests", len(requests))
	}

	runId := agent.Run().Id()
	journal := world.journal
	signed := world.readback(agent).signedRows(t)
	if len(signed) != 2 {
		t.Fatalf("got %d signed startup records, want two", len(signed))
	}
	systemKey, changeKey := agent.systemNodeId, agent.leafNodeId
	func() {
		journal.stateLock.Lock()
		defer journal.stateLock.Unlock()
		sessionRun := journal.runs[runId]
		if sessionRun == nil {
			t.Fatal("the journal holds no startup for the accepted run")
		}
		for _, key := range []string{systemKey, changeKey} {
			original, opened := sessionRun.keyNodes[key], signed[key]
			if original == nil || original.journaled == nil || opened == nil {
				t.Fatalf("startup record %q is missing its original result or signed readback", key)
			}
			if len(opened.body.GetParts()) != 0 || len(opened.body.GetSameAs()) != 0 ||
				opened.body.GetRedactions() != 0 || opened.body.GetStubs() != 0 {
				t.Fatalf("startup record %q did not keep its ordinary inline item", key)
			}
			written := original.journaled
			if written.Entry == nil || *written.Entry != opened.ref || written.Key != key ||
				!bytes.Equal(written.NodeId[:], opened.body.GetNodeId()) ||
				!bytes.Equal(written.ItemSha256[:], opened.body.GetItemSha256()) ||
				!bytes.Equal(written.ChainSha256[:], opened.body.GetChainSha256()) ||
				!bytes.Equal(written.Item, opened.body.GetItem()) {
				t.Fatalf("startup record %q differs from the original native append result", key)
			}
		}
	}()

	system, change := signed[systemKey], signed[changeKey]
	parentKey, parented := change.entry.ParentId()
	if system.ref.Seq != 1 || change.ref.Seq != 2 || change.entry.Type() != HarnessPiEntryModelChange ||
		!parented || parentKey != systemKey || change.entry.object.str("modelId") != harnessTestModel {
		t.Fatal("the signed startup does not link the system to the initial model change")
	}
	message := system.entry.Message()
	if message == nil || message.Role() != HarnessPiRoleSystem {
		t.Fatal("the signed first startup record is missing its system message")
	}
	declarations := message.Field("toolsAdded")
	var declared []*HarnessPiTool
	if err := json.Unmarshal(declarations, &declared); err != nil {
		t.Fatal(err)
	}
	if len(declared) != 1 || declared[0] == nil || declared[0].Name != "lookup" {
		t.Fatalf("unexpected signed tool declarations %s", declarations)
	}
	return agent, bytes.Clone(declarations)
}

// Two successful native starts can have equal signed tool declarations and distinct accepted tool ceilings.
func TestHarnessSignedStartupCanShareDeclarationsAcrossToolCeilings(t *testing.T) {
	later := &harnessInitialCeilingUnavailableTestTool{harnessTestTool: &harnessTestTool{name: "later"}}
	tools := map[string]*HarnessToolSpec{
		"lookup": harnessTestSpec(&harnessTestTool{name: "lookup"}, true, HarnessProfileLocal),
		"later":  harnessTestSpec(later, true, HarnessProfileLocal),
	}
	first, firstDeclarations := testHarnessSignedToolCeilingStart(t, tools, []string{"lookup"})
	second, secondDeclarations := testHarnessSignedToolCeilingStart(t, tools, []string{"lookup", "later"})
	if first.Id() == second.Id() || first.Run().Id() == second.Run().Id() {
		t.Fatal("the two starts did not allocate distinct agents and runs")
	}
	if !bytes.Equal(firstDeclarations, secondDeclarations) {
		t.Fatalf("signed declarations differ: %s and %s", firstDeclarations, secondDeclarations)
	}
}

// An accepted startup can index a spooled model change. A later valid seal leaves its original append outcome nil.
func TestHarnessStartupRetainsOriginalSpoolOutcomeAfterDrain(t *testing.T) {
	tools := map[string]*HarnessToolSpec{
		"lookup": harnessTestSpec(&harnessTestTool{name: "lookup"}, true, HarnessProfileLocal),
	}
	ingest := DefaultSidecarSettings().Ingest
	var localStore SidecarStore
	var initialSpoolBytes int64
	refuseModelChange := true
	var refusedHeader *StoredRecordHeader
	var attemptedSequences []uint64
	world := newTestHarnessToolCeilingWorld(t, tools, func(store SidecarStore, args *SidecarRecordArgs) {
		localStore = store
		spool, err := NewSpool(store, ingest)
		if err != nil {
			t.Fatal(err)
		}
		initialSpoolBytes = spool.ByteCount()
		args.Spool = spool
		sign := args.Sign
		args.Sign = func(purpose string, signedType bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
			if purpose == RecordEntryPurpose && signedType == bridge.SignedType_SIGNED_RECORD_HEADER {
				header, err := ParseStoredRecordHeader(body)
				if err != nil {
					return nil, err
				}
				if header.Kind() == RecordKindSessionEntry {
					seq := header.Header.GetSeq()
					attemptedSequences = append(attemptedSequences, seq)
					if refuseModelChange && seq == 2 {
						refusedHeader = header
						return nil, ErrSidecarStoreLocked
					}
				}
			}
			return sign(purpose, signedType, body, agentId)
		}
	})
	started, err := world.harness.NewAgent(t.Context(), &HarnessAgentSpec{Model: harnessTestModel, Tools: []string{"lookup"}})
	if err != nil {
		t.Fatal(err)
	}
	agent := started.(*harnessAgent)
	runId, agentId := agent.Run().Id(), agent.Id()
	if !slices.Equal(agent.spec.Tools, []string{"lookup"}) || refusedHeader == nil ||
		!bytes.Equal(refusedHeader.Header.GetRunId(), runId[:]) || !bytes.Equal(refusedHeader.Header.GetAgentId(), agentId[:]) ||
		!slices.Equal(attemptedSequences, []uint64{1, 2}) {
		t.Fatalf("the accepted startup did not reach the intended signer refusal, sequences %v", attemptedSequences)
	}
	systemKey, changeKey := agent.systemNodeId, agent.leafNodeId
	systemWritten, changeWritten := func() (*SessionJournaled, *SessionJournaled) {
		world.journal.stateLock.Lock()
		defer world.journal.stateLock.Unlock()
		run := world.journal.runs[runId]
		if run == nil || run.keyNodes[systemKey] == nil || run.keyNodes[changeKey] == nil {
			t.Fatal("the accepted run has no original startup outcomes")
		}
		return run.keyNodes[systemKey].journaled, run.keyNodes[changeKey].journaled
	}()
	if systemWritten == nil || systemWritten.Entry == nil || changeWritten == nil || changeWritten.Entry != nil {
		t.Fatal("startup did not return an exact system ref and an unsealed model change")
	}
	systemRef := *systemWritten.Entry
	readback := world.readback(agent)
	before := readback.signedRows(t)
	if len(before) != 1 || before[systemKey] == nil || before[systemKey].ref != systemRef {
		t.Fatal("only the original signed system should be present before drain")
	}
	spoolBytes := func() int64 {
		spool, err := NewSpool(localStore, ingest)
		if err != nil {
			t.Fatal(err)
		}
		return spool.ByteCount()
	}
	if spoolBytes() <= initialSpoolBytes {
		t.Fatal("startup did not leave a persisted spool record")
	}
	freshIndex := func() *SessionJournal {
		index, err := NewSessionJournal(&SessionJournalArgs{Record: world.record, Store: world.session.store,
			Redactor: world.session.redactor, Clock: world.session.clock, Ingest: world.session.ingest})
		if err != nil {
			t.Fatal(err)
		}
		return index
	}
	testHarnessAssistantCheckIndex(t, freshIndex(), runId, changeKey, &protocol.SessionEntryBody{
		NodeId: changeWritten.NodeId.Bytes(), ItemSha256: changeWritten.ItemSha256[:], ChainSha256: changeWritten.ChainSha256[:],
	})

	refuseModelChange = false
	if err := world.record.DrainSpool(t.Context()); err != nil {
		t.Fatal(err)
	}
	after := readback.signedRows(t)
	system, change := after[systemKey], after[changeKey]
	if len(after) != 2 || system == nil || system.ref != systemRef || change == nil || change.ref.Seq != 2 ||
		changeWritten.Entry != nil || !slices.Equal(attemptedSequences, []uint64{1, 2, 2}) || spoolBytes() != initialSpoolBytes {
		t.Fatal("drain did not add exactly the late signed model change")
	}
	parentKey, parented := change.entry.ParentId()
	if change.entry.Type() != HarnessPiEntryModelChange || !parented || parentKey != systemKey ||
		!bytes.Equal(change.body.GetParentNodeId(), systemWritten.NodeId.Bytes()) ||
		!bytes.Equal(change.body.GetNodeId(), changeWritten.NodeId.Bytes()) ||
		!bytes.Equal(change.body.GetItemSha256(), changeWritten.ItemSha256[:]) ||
		!bytes.Equal(change.body.GetChainSha256(), changeWritten.ChainSha256[:]) ||
		!bytes.Equal(change.body.GetItem(), changeWritten.Item) {
		t.Fatal("the late signed model change does not match the originally indexed item and parent")
	}
	index := freshIndex()
	testHarnessAssistantCheckIndex(t, index, runId, systemKey, system.body)
	testHarnessAssistantCheckIndex(t, index, runId, changeKey, change.body)

	head := readback.head(t)
	if head.Seq != change.ref.Seq || head.Leaf != change.ref.Leaf {
		t.Fatal("the model change did not extend the writer's current head")
	}
	if err := world.record.DrainSpool(t.Context()); err != nil {
		t.Fatal(err)
	}
	replayed := readback.signedRows(t)
	if len(replayed) != 2 || replayed[systemKey] == nil || replayed[systemKey].ref != systemRef ||
		replayed[changeKey] == nil || replayed[changeKey].ref != change.ref || readback.head(t) != head ||
		changeWritten.Entry != nil || !slices.Equal(attemptedSequences, []uint64{1, 2, 2}) {
		t.Fatal("a repeated drain changed the signed history or the original append outcome")
	}
	if got := len(world.router.made()); got != 0 {
		t.Fatalf("startup and replay sent %d inference requests", got)
	}
}
