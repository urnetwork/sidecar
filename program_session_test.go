//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A root body with the exact item and chain hashes its owning writer signs.
func testProgramRunBody(item []byte, kind sidecar.SessionNodeType, program *sidecar.Id) *protocol.SessionEntryBody {
	nodeId := sidecar.NewId()
	itemHash := sha256.Sum256(item)
	chainHash := testSessionChain(make([]byte, sha256.Size), itemHash[:])
	body := &protocol.SessionEntryBody{NodeId: nodeId.Bytes(), Type: uint32(kind), Item: item,
		ItemSha256: itemHash[:], ChainSha256: chainHash[:]}
	if program != nil {
		body.ProgramId = program.Bytes()
	}
	return body
}

// A body built from the native Harness's encoded entry shape.
func testProgramRunPiBody(t *testing.T, entry *sidecar.HarnessPiEntry, kind sidecar.SessionNodeType,
	program *sidecar.Id) *protocol.SessionEntryBody {
	t.Helper()
	item, err := entry.Json()
	if err != nil {
		t.Fatal(err)
	}
	return testProgramRunBody(item, kind, program)
}

// A native system root written before the first user turn.
func testProgramRunSystem(t *testing.T, world *testSessionJournalWorld, program *sidecar.Id) *protocol.SessionEntryBody {
	t.Helper()
	entry := sidecar.NewHarnessPiMessageEntry(sidecar.NewHarnessPiEntryId(), "", world.world.clock.Now(),
		testSessionRebuildSystem("Read the example."))
	return testProgramRunPiBody(t, entry, sidecar.SessionNodeMessage, program)
}

// Builds the ordinary model-change child that the native Harness journals after its system root.
func testProgramRunModelChange(t *testing.T, world *testSessionJournalWorld, parentKey string,
	parentBody *protocol.SessionEntryBody) (string, *protocol.SessionEntryBody) {
	t.Helper()
	entry := sidecar.NewHarnessPiModelChangeEntry(sidecar.NewHarnessPiEntryId(), parentKey, world.world.clock.Now(),
		&sidecar.HarnessPiModelChange{Provider: "fixture", ModelId: "fixture-model", ChangedBy: sidecar.HarnessModelChangedByPerson})
	body := testProgramRunPiBody(t, entry, sidecar.SessionNodeModelChange, nil)
	body.ParentNodeId = parentBody.NodeId
	chain := testSessionChain(parentBody.ChainSha256, body.ItemSha256)
	body.ChainSha256 = chain[:]
	return entry.Id(), body
}

// Alters an item while keeping its hashes valid, so the native shape check has to reject it.
func testProgramRunChangeItem(t *testing.T, body *protocol.SessionEntryBody, pointer string, value any) {
	t.Helper()
	var item any
	if err := json.Unmarshal(body.Item, &item); err != nil {
		t.Fatal(err)
	}
	if err := sidecar.SessionPointerSet(item, pointer, value); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(item)
	if err != nil {
		t.Fatal(err)
	}
	body.Item = encoded
	itemHash := sha256.Sum256(encoded)
	chain := testSessionChain(make([]byte, sha256.Size), itemHash[:])
	body.ItemSha256, body.ChainSha256 = itemHash[:], chain[:]
}

// Seals a session node through the real record format for the synthetic device and vault.
func testSealProgramRun(t *testing.T, hand *testRecordHandChain, runId sidecar.Id, body *protocol.SessionEntryBody,
	source sidecar.RecordSource, tainted bool) *sidecar.RecordSealedEntry {
	t.Helper()
	return testSealProgramRunForAgent(t, hand, runId, runId, body, source, tainted)
}

// Signs the run and agent independently so a valid writer can supply inconsistent session headers.
func testSealProgramRunForAgent(t *testing.T, hand *testRecordHandChain, runId sidecar.Id, agentId sidecar.Id,
	body *protocol.SessionEntryBody, source sidecar.RecordSource, tainted bool) *sidecar.RecordSealedEntry {
	t.Helper()
	world := hand.device.world
	sealed, err := sidecar.RecordSeal(hand.env, &sidecar.RecordSealArgs{
		LogId: world.vaultId, Kind: sidecar.RecordKindSessionEntry, Source: source, RunId: &runId,
		AgentId: &agentId, AgentSource: sidecar.RecordAgentSourceAsserted,
		TimeMillis: world.clock.Now().UnixMilli(), Tainted: tainted, PolicyVersion: world.auth.Tip().Pin().GetVersion(),
		Body: body,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sealed.Clear)
	return sealed
}

// The run id and writer alone cannot bind a different agent's node or a gateway input to the native program.
func TestProgramOfRunChecksSessionAgent(t *testing.T) {
	for _, test := range []struct {
		name       string
		otherAgent bool
		source     sidecar.RecordSource
	}{
		{name: "own model change", source: sidecar.RecordSourceObserved},
		{name: "different agent", otherAgent: true, source: sidecar.RecordSourceObserved},
		{name: "hook input", source: sidecar.RecordSourceHook},
	} {
		world := newTestSessionJournalWorld(t, nil, nil)
		hand := world.device.handChain()
		runId, agentId, programId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
		entry := sidecar.NewHarnessPiMessageEntry(sidecar.NewHarnessPiEntryId(), "", world.world.clock.Now(),
			testSessionRebuildSystem("Read the example."))
		body := testProgramRunPiBody(t, entry, sidecar.SessionNodeMessage, &programId)
		root := testSealProgramRunForAgent(t, hand, runId, agentId, body, sidecar.RecordSourceObserved, false)
		_, change := testProgramRunModelChange(t, world, entry.Id(), body)
		nextAgent := agentId
		if test.otherAgent {
			nextAgent = sidecar.NewId()
		}
		next := testSealProgramRunForAgent(t, hand, runId, nextAgent, change, test.source, false)
		world.device.pushSessionHand([]uint64{1, 2}, []*sidecar.RecordSealedEntry{root, next}, nil, nil, nil)
		store := testOpenProgramStore(t, world.record)
		for range 2 {
			got, err := store.ProgramOfRun(t.Context(), runId)
			if test.otherAgent || test.source == sidecar.RecordSourceHook {
				if got != nil || !errors.Is(err, sidecar.ErrProgramRunUnavailable) {
					t.Errorf("%s: mismatched session returned %v, %v", test.name, got, err)
				}
				if reads := world.world.streams.BodyReadCount(world.device.sidecarId); reads != 1 {
					t.Errorf("%s: read %d bodies, want only the root", test.name, reads)
				}
			} else if err != nil || got == nil || *got != programId {
				t.Errorf("%s: matching session returned %v, %v", test.name, got, err)
			}
		}
	}
}

func TestProgramOfRunReadsOwnedRoot(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	hand := world.device.handChain()
	runId, childRunId, programId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	rootEntry := sidecar.NewHarnessPiMessageEntry(sidecar.NewHarnessPiEntryId(), "", world.world.clock.Now(),
		testSessionRebuildSystem("Read the example."))
	rootBody := testProgramRunPiBody(t, rootEntry, sidecar.SessionNodeMessage, &programId)
	var item any
	if err := json.Unmarshal(rootBody.Item, &item); err != nil {
		t.Fatal(err)
	}
	skill := "You are an agent of ur."
	skillHash := sha256.Sum256([]byte(skill))
	part := &protocol.SessionPart{Pointer: "/message/sections/skill", Sha256: skillHash[:],
		Size: uint64(len(skill)), Omitted: true}
	if err := sidecar.SessionPointerSet(item, part.Pointer, sidecar.SessionPartRefOf(part)); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(item)
	if err != nil {
		t.Fatal(err)
	}
	rootBody = testProgramRunBody(encoded, sidecar.SessionNodeMessage, &programId)
	rootBody.Parts = []*protocol.SessionPart{part}
	root := testSealProgramRun(t, hand, runId, rootBody, sidecar.RecordSourceObserved, false)
	modelKey, followingBody := testProgramRunModelChange(t, world, rootEntry.Id(), rootBody)
	following := testSealProgramRun(t, hand, runId, followingBody, sidecar.RecordSourceObserved, false)
	childLink := sidecar.NewHarnessPiLinkEntry(sidecar.NewHarnessPiEntryId(), "", world.world.clock.Now(), &sidecar.HarnessPiLink{
		To: "parent", AgentId: runId, RunId: runId, Place: sidecar.HarnessLaunchWhereLocal, NodeId: modelKey,
	})
	childBody := testProgramRunPiBody(t, childLink, sidecar.SessionNodeLink, &programId)
	child := testSealProgramRun(t, hand, childRunId, childBody, sidecar.RecordSourceObserved, false)
	world.device.pushSessionHand([]uint64{1, 2, 3}, []*sidecar.RecordSealedEntry{root, following, child}, nil, nil, nil)
	store := testOpenProgramStore(t, world.record)

	for _, run := range []struct {
		id        sidecar.Id
		wantReads int
	}{{id: childRunId, wantReads: 1}, {id: runId, wantReads: 3}, {id: runId, wantReads: 3}} {
		got, err := store.ProgramOfRun(t.Context(), run.id)
		if err != nil || got == nil || *got != programId {
			t.Fatalf("program of %s = %v, %v, want %s", run.id, got, err, programId)
		}
		if reads := world.world.streams.BodyReadCount(world.device.sidecarId); reads != run.wantReads {
			t.Fatalf("read %d bodies after %s, want %d", reads, run.id, run.wantReads)
		}
	}

	held, ok := world.record.Reader().Entry(world.world.vaultId, root.EntryId)
	if !ok || len(held.Copies) != 1 || held.State != sidecar.RecordEntryLive {
		t.Fatal("the requested root is not held")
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
		t.Fatalf("previously held root after erasure = %v, %v", got, err)
	}
	if reads := world.world.streams.BodyReadCount(world.device.sidecarId); reads != 3 {
		t.Fatalf("body reads after erasure = %d, want 3", reads)
	}
}

func TestProgramOfRunLeavesLegacyAndExternalRunsUnassociated(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	hand := world.device.handChain()
	programId := sidecar.NewId()
	legacyRun, hookRun, outputRun := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	legacyEntry := sidecar.NewHarnessPiMessageEntry(sidecar.NewHarnessPiEntryId(), "", world.world.clock.Now(),
		testSessionRebuildSystem("Read the legacy example."))
	legacyBody := testProgramRunPiBody(t, legacyEntry, sidecar.SessionNodeMessage, nil)
	legacy := testSealProgramRun(t, hand, legacyRun, legacyBody, sidecar.RecordSourceObserved, false)
	_, legacyModelBody := testProgramRunModelChange(t, world, legacyEntry.Id(), legacyBody)
	legacyModel := testSealProgramRun(t, hand, legacyRun, legacyModelBody, sidecar.RecordSourceObserved, false)
	hookBody := testProgramRunSystem(t, world, &programId)
	hook := testSealProgramRun(t, hand, hookRun, hookBody, sidecar.RecordSourceHook, false)
	// Gateway output is observed and can be parentless. Even signed program bytes do not make its item a native root.
	outputBody := testProgramRunBody([]byte(`{"content":"program_id","role":"assistant","type":"message"}`),
		sidecar.SessionNodeMessage, &programId)
	output := testSealProgramRun(t, hand, outputRun, outputBody, sidecar.RecordSourceObserved, false)
	world.device.pushSessionHand([]uint64{1, 2, 3, 4}, []*sidecar.RecordSealedEntry{
		legacy, legacyModel, hook, output,
	}, nil, nil, nil)
	store := testOpenProgramStore(t, world.record)

	for _, test := range []struct {
		name      string
		run       sidecar.Id
		wantErr   error
		wantReads int
	}{
		{name: "unknown", run: sidecar.NewId(), wantErr: sidecar.ErrProgramRunUnavailable},
		{name: "hook", run: hookRun},
		{name: "cold legacy with model change", run: legacyRun, wantReads: 2},
		{name: "legacy repeated", run: legacyRun, wantReads: 2},
		{name: "observed gateway", run: outputRun, wantErr: sidecar.ErrProgramRunUnavailable, wantReads: 3},
	} {
		got, err := store.ProgramOfRun(t.Context(), test.run)
		if got != nil || !errors.Is(err, test.wantErr) {
			t.Errorf("%s: program = %v, %v, want no program and %v", test.name, got, err, test.wantErr)
		}
		if reads := world.world.streams.BodyReadCount(world.device.sidecarId); reads != test.wantReads {
			t.Errorf("%s: read %d bodies, want %d", test.name, reads, test.wantReads)
		}
	}
}

func TestProgramOfRunRefusesUnprovedRoot(t *testing.T) {
	for _, test := range []struct {
		name             string
		wantProgramReads int
	}{
		{name: "withheld first root"},
		{name: "missing earlier header"},
		{name: "fork"},
		{name: "competing roots", wantProgramReads: 2},
		{name: "id-less first root with held competitor", wantProgramReads: 1},
		{name: "wrong signer"},
		{name: "flagged"},
		{name: "zero id", wantProgramReads: 1},
		{name: "malformed id", wantProgramReads: 1},
		{name: "malformed Pi parent", wantProgramReads: 1},
		{name: "malformed Pi entry id", wantProgramReads: 1},
		{name: "system with content", wantProgramReads: 1},
		{name: "system with malformed tool", wantProgramReads: 1},
		{name: "malformed parent-link node", wantProgramReads: 1},
	} {
		world := newTestSessionJournalWorld(t, nil, nil)
		hand := world.device.handChain()
		runId, programId := sidecar.NewId(), sidecar.NewId()
		body := testProgramRunSystem(t, world, &programId)
		switch test.name {
		case "zero id":
			body.ProgramId = (sidecar.Id{}).Bytes()
		case "malformed id":
			body.ProgramId = []byte{1}
		case "id-less first root with held competitor":
			body.ProgramId = nil
		case "malformed Pi parent":
			testProgramRunChangeItem(t, body, "/parentId", 7)
		case "malformed Pi entry id":
			testProgramRunChangeItem(t, body, "/id", "not a Pi entry id")
		case "system with content":
			testProgramRunChangeItem(t, body, "/message/content", "Gateway text")
		case "system with malformed tool":
			testProgramRunChangeItem(t, body, "/message/toolsAdded", []any{map[string]any{"name": "example"}})
		case "malformed parent-link node":
			link := sidecar.NewHarnessPiLinkEntry(sidecar.NewHarnessPiEntryId(), "", world.world.clock.Now(),
				&sidecar.HarnessPiLink{To: "parent", AgentId: sidecar.NewId(), RunId: sidecar.NewId(),
					Place: sidecar.HarnessLaunchWhereLocal, NodeId: "not a Pi entry id"})
			body = testProgramRunPiBody(t, link, sidecar.SessionNodeLink, &programId)
		}
		first := testSealProgramRun(t, hand, runId, body, sidecar.RecordSourceObserved, test.name == "flagged")
		var later *sidecar.RecordSealedEntry
		switch test.name {
		case "withheld first root":
			later = testSealProgramRun(t, hand, runId, testProgramRunSystem(t, world, &programId), sidecar.RecordSourceObserved, false)
			world.device.pushSessionHand([]uint64{1, 2}, []*sidecar.RecordSealedEntry{first, later}, nil, []int{0}, nil)
		case "missing earlier header":
			later = testSealProgramRun(t, hand, runId, testProgramRunSystem(t, world, &programId), sidecar.RecordSourceObserved, false)
			world.device.pushSessionHand([]uint64{1}, []*sidecar.RecordSealedEntry{later}, nil, nil, nil)
		case "fork":
			fork := testSealProgramRun(t, world.device.handChain(), runId, testProgramRunSystem(t, world, &programId),
				sidecar.RecordSourceObserved, false)
			world.device.pushSessionHand([]uint64{1}, []*sidecar.RecordSealedEntry{first}, nil, nil, nil)
			world.device.pushSessionHand([]uint64{2}, []*sidecar.RecordSealedEntry{fork}, nil, nil, nil)
		case "competing roots":
			second := testSealProgramRun(t, hand, runId, testProgramRunSystem(t, world, &programId), sidecar.RecordSourceObserved, false)
			world.device.pushSessionHand([]uint64{1, 2}, []*sidecar.RecordSealedEntry{first, second}, nil, nil, nil)
		case "id-less first root with held competitor":
			later = testSealProgramRun(t, hand, runId, testProgramRunSystem(t, world, &programId), sidecar.RecordSourceObserved, false)
			world.device.pushSessionHand([]uint64{1, 2}, []*sidecar.RecordSealedEntry{first, later}, nil, nil, nil)
		case "wrong signer":
			other := world.world.device(true)
			foreign := testSealProgramRun(t, other.handChain(), runId, body, sidecar.RecordSourceObserved, false)
			other.pushSessionHand([]uint64{1}, []*sidecar.RecordSealedEntry{foreign}, nil, nil, nil)
		default:
			world.device.pushSessionHand([]uint64{1}, []*sidecar.RecordSealedEntry{first}, nil, nil, nil)
		}
		if later != nil {
			reader := world.record.Reader()
			if err := reader.Sync(t.Context(), world.world.vaultId); err != nil {
				t.Errorf("%s: sync later candidate: %v", test.name, err)
				continue
			}
			if count, err := reader.FetchBodies(t.Context(), world.world.vaultId, func(entry *sidecar.RecordReadEntry) bool {
				return entry.EntryId == later.EntryId
			}); err != nil || count != 1 {
				t.Errorf("%s: hold later body: %d, %v", test.name, count, err)
				continue
			}
			if entry, ok := reader.Entry(world.world.vaultId, later.EntryId); !ok || entry.State != sidecar.RecordEntryLive {
				t.Errorf("%s: later candidate was not held", test.name)
				continue
			}
		}
		reads := world.world.streams.BodyReadCount(world.device.sidecarId)
		got, err := testOpenProgramStore(t, world.record).ProgramOfRun(t.Context(), runId)
		if got != nil || !errors.Is(err, sidecar.ErrProgramRunUnavailable) {
			t.Errorf("%s: unproved program = %v, %v", test.name, got, err)
		}
		if more := world.world.streams.BodyReadCount(world.device.sidecarId) - reads; more != test.wantProgramReads {
			t.Errorf("%s: read %d bodies during lookup, want %d", test.name, more, test.wantProgramReads)
		}
	}
}

func TestProgramOfRunLeavesCrossRunRootsUnavailable(t *testing.T) {
	for _, name := range []string{"self parent", "zero parent node", "bad chain", "missing parent", "cross-run root"} {
		world := newTestSessionJournalWorld(t, nil, nil)
		hand := world.device.handChain()
		parentRun, runId, programId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
		parentBody := testProgramRunSystem(t, world, &programId)
		parent := testSealProgramRun(t, hand, parentRun, parentBody, sidecar.RecordSourceObserved, false)
		body := testProgramRunSystem(t, world, &programId)
		body.ParentRunId = parentRun.Bytes()
		body.ParentNodeId = parentBody.NodeId
		switch name {
		case "self parent":
			body.ParentRunId = runId.Bytes()
		case "zero parent node":
			body.ParentNodeId = (sidecar.Id{}).Bytes()
		case "missing parent":
			body.ParentNodeId = sidecar.NewId().Bytes()
		}
		chain := testSessionChain(parentBody.ChainSha256, body.ItemSha256)
		if name == "bad chain" {
			chain[0] ^= 1
		}
		body.ChainSha256 = chain[:]
		continued := testSealProgramRun(t, hand, runId, body, sidecar.RecordSourceObserved, false)
		world.device.pushSessionHand([]uint64{1, 2}, []*sidecar.RecordSealedEntry{parent, continued}, nil, nil, nil)
		got, err := testOpenProgramStore(t, world.record).ProgramOfRun(t.Context(), runId)
		if got != nil || !errors.Is(err, sidecar.ErrProgramRunUnavailable) {
			t.Errorf("%s: continuation program = %v, %v", name, got, err)
		}
		if reads := world.world.streams.BodyReadCount(world.device.sidecarId); reads != 1 {
			t.Errorf("%s: read %d bodies, want only the requested root", name, reads)
		}
	}
}

// Changes the permitted vault after a body read begins, without changing the observed record.
type testProgramRunVaultChange struct {
	sidecar.RecordStreams
	change func()
}

func (self *testProgramRunVaultChange) ReadBody(ctx context.Context, vaultId sidecar.Id, writerId sidecar.Id,
	version uint64, path string) (*sidecar.Blob, error) {
	body, err := self.RecordStreams.ReadBody(ctx, vaultId, writerId, version, path)
	if err == nil {
		self.change()
	}
	return body, err
}

func TestProgramOfRunChecksTheCurrentOwnVault(t *testing.T) {
	testProgramOfRunAfterVaultChange(t)
	testProgramOfRunAfterNewVersion(t)
}

// Checks the authorization change while the body read is in flight.
func testProgramOfRunAfterVaultChange(t *testing.T) {
	t.Helper()
	const name = "vault changed during read"
	world := newTestSessionJournalWorld(t, nil, nil)
	runId, programId := sidecar.NewId(), sidecar.NewId()
	root := testSealProgramRun(t, world.device.handChain(), runId, testProgramRunSystem(t, world, &programId),
		sidecar.RecordSourceObserved, false)
	world.device.pushSessionHand([]uint64{1}, []*sidecar.RecordSealedEntry{root}, nil, nil, nil)
	oldVault := world.world.vaultId
	changed := false
	world.record.Bind(&testProgramRunVaultChange{RecordStreams: world.device.tap, change: func() {
		delete(world.world.fixture.Vaults, world.world.memberId)
		world.world.publish()
		changed = true
	}}, world.world.auth.Tip)
	got, err := testOpenProgramStore(t, world.record).ProgramOfRun(t.Context(), runId)
	if !changed || got != nil || !errors.Is(err, sidecar.ErrProgramVaultUnavailable) {
		t.Errorf("%s: program = %v, %v, vault changed %v", name, got, err, changed)
	}
	if reads := world.world.streams.BodyReadCount(world.device.sidecarId); reads != 1 {
		t.Errorf("%s: read %d bodies while leaving %s, want 1", name, reads, oldVault)
	}
}

// Checks the original association after a later confirmed definition.
func testProgramOfRunAfterNewVersion(t *testing.T) {
	t.Helper()
	const name = "same id after a new version"
	world := newTestSessionJournalWorld(t, nil, nil)
	store := testOpenProgramStore(t, world.record)
	program := testVaultProgram()
	first := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)
	runId := sidecar.NewId()
	world.world.runs.StartRun(runId)
	testRecordAppend(t, world.record, &sidecar.RecordDraft{
		Kind: sidecar.RecordKindSessionEntry, Source: sidecar.RecordSourceObserved, RunId: &runId, AgentId: &runId,
		Body: testProgramRunSystem(t, world, &program.Id),
	})
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatalf("%s: flush record: %v", name, err)
	}
	next := *program
	next.Name = "The person's new name"
	second := testPutVaultProgram(t, store, &next, &first.EntryId, sidecar.RecordSourceApprover)
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatalf("%s: flush record: %v", name, err)
	}
	newest, err := store.Get(t.Context(), program.Id)
	if err != nil || newest == nil || newest.EntryId != second.EntryId {
		t.Errorf("%s: newest definition = %v, %v", name, newest, err)
	}
	pushes := world.device.tap.pushCount()
	got, err := store.ProgramOfRun(t.Context(), runId)
	if err != nil || got == nil || *got != program.Id || world.device.tap.pushCount() != pushes {
		t.Errorf("%s: program = %v, %v, pushed records during lookup %d", name, got, err, world.device.tap.pushCount()-pushes)
	}
}
