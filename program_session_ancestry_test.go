//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Three native Pi items linked both by Pi keys and by the session's node and chain commitments.
func testProgramPromptNodes(t *testing.T, world *testSessionJournalWorld, programId *sidecar.Id) []*protocol.SessionEntryBody {
	t.Helper()
	now := world.world.clock.Now()
	system := sidecar.NewHarnessPiMessageEntry(sidecar.NewHarnessPiEntryId(), "", now, testSessionRebuildSystem("Example"))
	root := testProgramRunPiBody(t, system, sidecar.SessionNodeMessage, programId)
	modelKey, model := testProgramRunModelChange(t, world, system.Id(), root)
	prompt := sidecar.NewHarnessPiMessageEntry(sidecar.NewHarnessPiEntryId(), modelKey, now,
		sidecar.NewHarnessPiUserMessage("Review the example.", nil, now.UnixMilli()))
	user := testProgramRunPiBody(t, prompt, sidecar.SessionNodeMessage, nil)
	user.ParentNodeId = model.NodeId
	chain := testSessionChain(model.ChainSha256, user.ItemSha256)
	user.ChainSha256 = chain[:]
	return []*protocol.SessionEntryBody{root, model, user}
}

// The public reader must recover the signed root of a real local stream after reopening.
// The four direct writes construct the fixture. They do not provide an atomic start operation.
func TestProgramOfRunRecoversPromptAncestry(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	store := testOpenProgramStore(t, world.record)
	program := testVaultProgram()
	program.Name = "Review the example."
	program.Agents[0].Spec.Model = "fixture-model"
	definition := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)
	runId, agentId := sidecar.NewId(), sidecar.NewId()
	world.world.runs.StartRun(runId)
	var refs []*sidecar.RecordEntryRef
	for _, node := range testProgramPromptNodes(t, world, &program.Id) {
		ref := testRecordAppend(t, world.record, &sidecar.RecordDraft{
			Kind: sidecar.RecordKindSessionEntry, Source: sidecar.RecordSourceObserved, RunId: &runId, AgentId: &agentId,
			Body: node,
		})
		if ref.Spooled || ref.EntryId == (sidecar.Id{}) || ref.LogId != definition.LogId || ref.Seq <= definition.Seq {
			t.Fatalf("unexpected prompt record: %+v", ref)
		}
		refs = append(refs, ref)
	}
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.open(nil)
	store = testOpenProgramStore(t, world.record)
	pushes := world.device.tap.pushCount()
	for range 2 {
		got, err := store.ProgramOfRun(t.Context(), runId)
		if err != nil || got == nil || *got != program.Id {
			t.Fatalf("reopened program = %v, %v", got, err)
		}
		ok, err := store.ProgramRunBindingMatchesForTest(t.Context(), runId, program.Id, agentId, sidecar.SessionNodeMessage, refs[0])
		if err != nil || !ok {
			t.Fatalf("reopened root differs from the signed reference: %v", err)
		}
	}
	if world.device.tap.pushCount() != pushes {
		t.Fatal("looking up the run pushed a record")
	}
}

// A child on another device is admitted by its parent's run, which goes on as it is read there.
func TestProgramRunOpensWhileItWrites(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	store := testOpenProgramStore(t, world.record)
	programId, runId, agentId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	world.world.runs.StartRun(runId)
	writes := []func(){}
	for _, node := range testProgramPromptNodes(t, world, &programId) {
		writes = append(writes, func() {
			testRecordAppend(t, world.record, &sidecar.RecordDraft{
				Kind: sidecar.RecordKindSessionEntry, Source: sidecar.RecordSourceObserved, RunId: &runId, AgentId: &agentId,
				Body: node,
			})
			if err := world.record.Flush(t.Context()); err != nil {
				t.Fatal(err)
			}
		})
	}
	writes[0]()
	counts, bound, err := store.OpenProgramRunWhileItWritesForTest(t.Context(), runId, programId, agentId, writes[1:])
	if err != nil || !bound || !slices.Equal(counts, []int{1, 1, 1, 0}) {
		t.Fatalf("a run that goes on opened after views that named %v bodies, bound %t: %v", counts, bound, err)
	}
}

// A signed local child can share the program without being the system-root agent.
func TestProgramOfRunDistinguishesChildBinding(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	store := testOpenProgramStore(t, world.record)
	programId, runId, agentId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	childRunId, childAgentId := sidecar.NewId(), sidecar.NewId()
	world.world.runs.StartRun(runId)
	world.world.runs.StartRun(childRunId)
	entry := sidecar.NewHarnessPiMessageEntry(sidecar.NewHarnessPiEntryId(), "", world.world.clock.Now(),
		testSessionRebuildSystem("Example"))
	root := testProgramRunPiBody(t, entry, sidecar.SessionNodeMessage, &programId)
	parent := testRecordAppend(t, world.record, &sidecar.RecordDraft{
		Kind: sidecar.RecordKindSessionEntry, Source: sidecar.RecordSourceObserved, RunId: &runId, AgentId: &agentId, Body: root,
	})
	link := sidecar.NewHarnessPiLinkEntry(sidecar.NewHarnessPiEntryId(), "", world.world.clock.Now(), &sidecar.HarnessPiLink{
		To: sidecar.HarnessPiLinkParent, Place: sidecar.HarnessLaunchWhereLocal, RunId: runId, AgentId: agentId, NodeId: entry.Id(),
	})
	child := testRecordAppend(t, world.record, &sidecar.RecordDraft{
		Kind: sidecar.RecordKindSessionEntry, Source: sidecar.RecordSourceObserved, RunId: &childRunId, AgentId: &childAgentId,
		Body: testProgramRunPiBody(t, link, sidecar.SessionNodeLink, &programId),
	})
	if parent.Spooled || child.Spooled {
		t.Fatal("expected direct roots")
	}
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	got, err := store.ProgramOfRun(t.Context(), childRunId)
	if err != nil || got == nil || *got != programId {
		t.Fatalf("child program = %v, %v", got, err)
	}
	for _, check := range []struct {
		agent sidecar.Id
		kind  sidecar.SessionNodeType
		ref   *sidecar.RecordEntryRef
		want  bool
	}{
		{childAgentId, sidecar.SessionNodeLink, child, true},
		{childAgentId, sidecar.SessionNodeMessage, child, false},
		{agentId, sidecar.SessionNodeLink, child, false},
		{childAgentId, sidecar.SessionNodeLink, parent, false},
	} {
		ok, err := store.ProgramRunBindingMatchesForTest(t.Context(), childRunId, programId, check.agent, check.kind, check.ref)
		if err != nil || ok != check.want {
			t.Errorf("child binding returned %v, %v, want %v", ok, err, check.want)
		}
	}
}

// A later branch can point to an earlier node, and same_as can name an earlier materialized item.
func TestProgramOfRunChecksBranchReferences(t *testing.T) {
	for _, name := range []string{"valid branch", "tainted branch", "unknown item", "wrong item", "forward reference"} {
		world := newTestSessionJournalWorld(t, nil, nil)
		hand := world.device.handChain()
		runId, programId := sidecar.NewId(), sidecar.NewId()
		nodes := testProgramPromptNodes(t, world, &programId)
		model, user := nodes[1], nodes[2]
		branch := &protocol.SessionEntryBody{
			NodeId: sidecar.NewId().Bytes(), ParentNodeId: model.NodeId, Type: user.Type,
			SameAs: user.NodeId, ItemSha256: user.ItemSha256, ChainSha256: user.ChainSha256,
		}
		switch name {
		case "unknown item":
			branch.SameAs = sidecar.NewId().Bytes()
		case "wrong item":
			branch.SameAs = model.NodeId
		}
		nodes = append(nodes, branch)
		if name == "forward reference" {
			nodes[2], nodes[3] = nodes[3], nodes[2]
		}
		var signed []*sidecar.RecordSealedEntry
		for _, body := range nodes {
			tainted := name == "tainted branch" && body == branch
			signed = append(signed, testSealProgramRun(t, hand, runId, body, sidecar.RecordSourceObserved, tainted))
		}
		world.device.pushSessionHand([]uint64{1, 2, 3, 4}, signed, nil, nil, nil)
		got, err := testOpenProgramStore(t, world.record).ProgramOfRun(t.Context(), runId)
		if name == "valid branch" || name == "tainted branch" {
			if err != nil || got == nil || *got != programId {
				t.Errorf("valid branch returned %v, %v", got, err)
			}
		} else if got != nil || !errors.Is(err, sidecar.ErrProgramRunUnavailable) {
			t.Errorf("%s returned %v, %v", name, got, err)
		}
	}
}

// A writer can sign a valid header chain over disconnected or inconsistent session nodes.
func TestProgramOfRunRefusesDisconnectedNodes(t *testing.T) {
	for _, name := range []string{"orphan", "forward parent", "duplicate", "zero", "wrong chain", "wrong item", "legacy orphan"} {
		world := newTestSessionJournalWorld(t, nil, nil)
		hand := world.device.handChain()
		runId, programId := sidecar.NewId(), sidecar.NewId()
		nodes := testProgramPromptNodes(t, world, &programId)
		model, user := nodes[1], nodes[2]
		switch name {
		case "legacy orphan":
			nodes[0].ProgramId = nil
			fallthrough
		case "orphan":
			user.ParentNodeId = sidecar.NewId().Bytes()
		case "forward parent":
			nodes[1], nodes[2] = nodes[2], nodes[1]
		case "duplicate":
			user.NodeId = model.NodeId
		case "zero":
			user.NodeId = (sidecar.Id{}).Bytes()
		case "wrong chain":
			user.ChainSha256[0] ^= 1
		case "wrong item":
			user.ItemSha256[0] ^= 1
			chain := testSessionChain(model.ChainSha256, user.ItemSha256)
			user.ChainSha256 = chain[:]
		}
		var signed []*sidecar.RecordSealedEntry
		for _, body := range nodes {
			signed = append(signed, testSealProgramRun(t, hand, runId, body, sidecar.RecordSourceObserved, false))
		}
		world.device.pushSessionHand([]uint64{1, 2, 3}, signed, nil, nil, nil)
		store := testOpenProgramStore(t, world.record)
		for range 2 {
			got, err := store.ProgramOfRun(t.Context(), runId)
			if name == "legacy orphan" {
				if got != nil || err != nil {
					t.Errorf("legacy absence returned %v, %v", got, err)
				}
			} else if got != nil || !errors.Is(err, sidecar.ErrProgramRunUnavailable) {
				t.Errorf("%s returned %v, %v", name, got, err)
			}
		}
	}
}
