//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Use the Harness's actual Pi conversion. The signed parent and inherited id are fixture inputs.
// Neither the control route nor the writer supplies a positive association yet.
func testProgramContinuationRoot(t *testing.T, world *testSessionJournalWorld, sourceId, programId sidecar.Id,
	parent *protocol.SessionEntryBody) (string, *protocol.SessionEntryBody) {
	t.Helper()
	var item sidecar.HarnessPiEntry
	if err := json.Unmarshal(parent.GetItem(), &item); err != nil {
		t.Fatal(err)
	}
	entry := sidecar.NewHarnessPiMessageEntry(sidecar.NewHarnessPiEntryId(), item.Id(), world.world.clock.Now(),
		testSessionRebuildSystem("Continue the example."))
	converted := sidecar.ProgramContinuationRootForTest(entry)
	if key, ok := entry.ParentId(); !ok || key != item.Id() || converted.Field("parentId") != nil {
		t.Fatal("the Harness did not remove the other run's Pi parent from the new root")
	}
	body := testProgramRunPiBody(t, converted, sidecar.SessionNodeMessage, &programId)
	body.ParentRunId, body.ParentNodeId = sourceId.Bytes(), parent.GetNodeId()
	chain := testSessionChain(parent.GetChainSha256(), body.GetItemSha256())
	body.ChainSha256 = chain[:]
	return converted.Id(), body
}

// The selected source can be the root, an interior node or the tip. A later source branch is not its ancestor.
func TestProgramOfRunChecksLocalContinuation(t *testing.T) {
	for _, selected := range []int{0, 1, 2} {
		world := newTestSessionJournalWorld(t, nil, nil)
		program := testVaultProgram()
		program.Agents[0].Spec.Model = "fixture-model"
		definition := testPutVaultProgram(t, testOpenProgramStore(t, world.record), program, nil, sidecar.RecordSourceObserved)
		sourceId, sourceAgent := sidecar.NewId(), sidecar.NewId()
		runId, agentId := sidecar.NewId(), sidecar.NewId()
		world.world.runs.StartRun(sourceId)
		world.world.runs.StartRun(runId)
		appendNode := func(run, agent sidecar.Id, body *protocol.SessionEntryBody) *sidecar.RecordEntryRef {
			t.Helper()
			ref := testRecordAppend(t, world.record, &sidecar.RecordDraft{
				Kind: sidecar.RecordKindSessionEntry, Source: sidecar.RecordSourceObserved, RunId: &run, AgentId: &agent, Body: body,
			})
			if ref.Spooled || ref.LogId != definition.LogId || ref.Seq <= definition.Seq {
				t.Fatal("expected a direct signed record in the program vault")
			}
			return ref
		}
		source := testProgramPromptNodes(t, world, &program.Id)
		var selectedRef *sidecar.RecordEntryRef
		for i, node := range source {
			ref := appendNode(sourceId, sourceAgent, node)
			if i == selected {
				selectedRef = ref
			}
		}
		key, root := testProgramContinuationRoot(t, world, sourceId, program.Id, source[selected])
		ref := appendNode(runId, agentId, root)
		_, model := testProgramRunModelChange(t, world, key, root)
		appendNode(runId, agentId, model)
		if err := world.record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		world.open(nil)
		store := testOpenProgramStore(t, world.record)
		pushes := world.device.tap.pushCount()
		for range 2 {
			got, err := store.ProgramOfRun(t.Context(), runId)
			if err != nil || got == nil || *got != program.Id {
				t.Fatalf("source node %d returned %v, %v", selected, got, err)
			}
			ok, err := store.ProgramRunBindingMatchesForTest(t.Context(), runId, program.Id, agentId, sidecar.SessionNodeMessage, ref)
			if err != nil || !ok {
				t.Fatalf("source node %d did not preserve the new signed root: %v", selected, err)
			}
		}
		if world.device.tap.pushCount() != pushes {
			t.Fatal("reading a continuation pushed a record")
		}

		// Removing the selected source in the synthetic vault invalidates even a previously held result.
		held, ok := world.record.Reader().Entry(world.world.vaultId, selectedRef.EntryId)
		if !ok || len(held.Copies) != 1 || held.State != sidecar.RecordEntryLive {
			t.Fatal("the selected source node is not held")
		}
		eraser := sidecar.NewId()
		if err := world.world.streams.Grant(world.world.vaultId, eraser, sidecartest.RecordStreamsScope{Admin: true}); err != nil {
			t.Fatal(err)
		}
		if _, err := world.world.streams.For(eraser).Erase(t.Context(), world.world.vaultId, &sidecar.RecordStreamErase{
			PushId: sidecar.NewId(), SealedNote: []byte("synthetic erasure note"),
			Keys: []*sidecar.RecordSlotKey{{SlotId: held.Copies[0].SlotId, KeyIndex: held.Copies[0].KeyIndex}},
		}); err != nil {
			t.Fatal(err)
		}
		if got, err := store.ProgramOfRun(t.Context(), runId); got != nil || !errors.Is(err, sidecar.ErrProgramRunUnavailable) {
			t.Fatalf("erased source node %d returned %v, %v", selected, got, err)
		}
	}
}

// A valid writer signature alone cannot turn an unavailable or disconnected parent into membership.
func TestProgramOfRunRefusesUnprovedContinuation(t *testing.T) {
	for _, name := range []string{"self", "missing run", "missing node", "wrong selected node", "wrong chain",
		"lost program", "substituted program", "legacy source", "source hook", "source orphan", "source agent",
		"flagged selection", "forward selection", "competing source root", "foreign writer", "missing source body"} {
		world := newTestSessionJournalWorld(t, nil, nil)
		programId, sourceId, runId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
		source := testProgramPromptNodes(t, world, &programId)
		_, root := testProgramContinuationRoot(t, world, sourceId, programId, source[1])
		agent := sourceId
		origin := sidecar.RecordSourceObserved
		var withhold []int
		switch name {
		case "self":
			root.ParentRunId = runId.Bytes()
		case "missing run":
			root.ParentRunId = sidecar.NewId().Bytes()
		case "missing node":
			root.ParentNodeId = sidecar.NewId().Bytes()
		case "wrong selected node":
			root.ParentNodeId = source[0].NodeId
		case "wrong chain":
			root.ChainSha256[0] ^= 1
		case "lost program":
			root.ProgramId = nil
		case "substituted program":
			root.ProgramId = sidecar.NewId().Bytes()
		case "legacy source":
			source[0].ProgramId = nil
		case "source hook":
			origin = sidecar.RecordSourceHook
		case "source orphan":
			source[1].ParentNodeId = sidecar.NewId().Bytes()
		case "source agent":
			agent = sidecar.NewId()
		case "missing source body":
			withhold = []int{1}
		}
		writer := world.device
		if name == "foreign writer" {
			writer = world.world.device(true)
		}
		hand := world.device.handChain()
		sourceHand := hand
		if writer != world.device {
			sourceHand = writer.handChain()
		}
		first := testSealProgramRun(t, sourceHand, sourceId, source[0], origin, false)
		var next *sidecar.RecordSealedEntry
		if name == "forward selection" {
			next = testSealProgramRun(t, hand, runId, root, sidecar.RecordSourceObserved, false)
		}
		selected := testSealProgramRunForAgent(t, sourceHand, sourceId, agent, source[1],
			sidecar.RecordSourceObserved, name == "flagged selection")
		if name == "foreign writer" {
			writer.pushSessionHand([]uint64{1, 2}, []*sidecar.RecordSealedEntry{first, selected}, nil, nil, nil)
			next = testSealProgramRun(t, hand, runId, root, sidecar.RecordSourceObserved, false)
			world.device.pushSessionHand([]uint64{1}, []*sidecar.RecordSealedEntry{next}, nil, nil, nil)
		} else {
			signed := []*sidecar.RecordSealedEntry{first, selected}
			if name == "competing source root" {
				signed = append(signed, testSealProgramRun(t, hand, sourceId,
					testProgramRunSystem(t, world, &programId), sidecar.RecordSourceObserved, false))
			}
			if name == "forward selection" {
				signed = []*sidecar.RecordSealedEntry{first, next, selected}
			} else {
				signed = append(signed, testSealProgramRun(t, hand, runId, root, sidecar.RecordSourceObserved, false))
			}
			world.device.pushSessionHand([]uint64{1, 2, 3, 4}[:len(signed)], signed, nil, withhold, nil)
		}
		store := testOpenProgramStore(t, world.record)
		for range 2 {
			got, err := store.ProgramOfRun(t.Context(), runId)
			if got != nil || !errors.Is(err, sidecar.ErrProgramRunUnavailable) {
				t.Fatalf("%s returned %v, %v", name, got, err)
			}
		}
	}
}

// A second cross-run boundary would require its own checked source. Do not accept the intermediate id alone.
func TestProgramOfRunRequiresDirectContinuationSource(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	programId, runId := sidecar.NewId(), sidecar.NewId()
	continuedId, laterId := sidecar.NewId(), sidecar.NewId()
	first := testProgramRunSystem(t, world, &programId)
	_, continued := testProgramContinuationRoot(t, world, runId, programId, first)
	_, later := testProgramContinuationRoot(t, world, continuedId, programId, continued)
	hand := world.device.handChain()
	entries := []*sidecar.RecordSealedEntry{
		testSealProgramRun(t, hand, runId, first, sidecar.RecordSourceObserved, false),
		testSealProgramRun(t, hand, continuedId, continued, sidecar.RecordSourceObserved, false),
		testSealProgramRun(t, hand, laterId, later, sidecar.RecordSourceObserved, false),
	}
	world.device.pushSessionHand([]uint64{1, 2, 3}, entries, nil, nil, nil)
	store := testOpenProgramStore(t, world.record)
	if got, err := store.ProgramOfRun(t.Context(), continuedId); err != nil || got == nil || *got != programId {
		t.Fatalf("direct continuation returned %v, %v", got, err)
	}
	if got, err := store.ProgramOfRun(t.Context(), laterId); got != nil || !errors.Is(err, sidecar.ErrProgramRunUnavailable) {
		t.Fatalf("indirect continuation returned %v, %v", got, err)
	}
}
