//go:build !ios_extension && !sidecar_http && !js

// CTXH-M11-06's prune (DESIGN-COMPUTE §24.10's prune row, §24.16's Erasure row; RECORD.md section 8) on sidecartest's
// streams: `ur record erase --run` erases every entry of the run, with --context its session entries and blobs alone,
// with --blobs-only its blobs alone; erasing a session entry by id erases its parts' blobs, and the plan lists, before
// anything is erased, the run's same_as nodes and the calls whose context it cuts and the runs that continue it; a
// person's erasure unconfirmed erases nothing. External, on session_storage_test.go's admin world.

package sidecar_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A run with a context entry, a tool result kept in blobs, a model call and a coverage entry: every kind a run holds.
func testRecordEraseRun(t *testing.T, world *testSessionJournalWorld) *testSessionRecorder {
	t.Helper()
	recorder, _ := testSessionCapRun(t, world, 200*1024)
	testRecordAppend(t, world.record, &sidecar.RecordDraft{Kind: sidecar.RecordKindContext, Source: sidecar.RecordSourceObserved, RunId: &recorder.run.RunId,
		Body: &protocol.ContextBody{Stage: 1, Harness: sidecar.HarnessRunHarnessName, Title: "read the logs"}})
	testRecordAppend(t, world.record, &sidecar.RecordDraft{Kind: sidecar.RecordKindCoverage, Source: sidecar.RecordSourceObserved, RunId: &recorder.run.RunId,
		Body: &protocol.Coverage{RunId: recorder.run.RunId.Bytes(), Sources: []string{sidecar.RecordCoverageSourceHarness}}})
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	return recorder
}

// The kinds of runId's entries whose keys are gone, and of those that stand, as another device reads them.
func testRecordEraseKinds(t *testing.T, world *testSessionJournalWorld, runId sidecar.Id) (gone []sidecar.RecordKind, stand []sidecar.RecordKind) {
	t.Helper()
	for _, entry := range testSessionCapRead(t, world, runId) {
		if entry.State.KeyGone() {
			gone = append(gone, entry.Kind())
		} else {
			stand = append(stand, entry.Kind())
		}
	}
	return gone, stand
}

// --run erases every entry of the run, every kind, and no other run's; unconfirmed it erases nothing.
func TestRecordEraseRunLeavesNoEntry(t *testing.T) {
	world := newTestSessionAdminWorld(t)
	recorder := testRecordEraseRun(t, world)
	other, _ := testSessionCapRun(t, world, 1024)
	spec := &sidecar.SessionPruneSpec{RunId: &recorder.run.RunId}
	if _, err := world.record.SessionPrune(t.Context(), spec, false, false); !errors.Is(err, sidecar.ErrRecordEraseUnconfirmed) {
		t.Fatalf("an unconfirmed prune: %v", err)
	}
	if gone, _ := testRecordEraseKinds(t, world, recorder.run.RunId); len(gone) != 0 {
		t.Fatalf("an unconfirmed prune erased %v", gone)
	}
	if _, err := world.record.SessionPrune(t.Context(), spec, true, true); !errors.Is(err, sidecar.ErrRecordEraseUnconfirmed) {
		t.Fatalf("a prune under a harness: %v", err)
	}
	if _, err := world.record.SessionPrune(t.Context(), spec, true, false); err != nil {
		t.Fatal(err)
	}
	gone, stand := testRecordEraseKinds(t, world, recorder.run.RunId)
	if len(stand) != 0 {
		t.Fatalf("entries of the run stand: %v", stand)
	}
	for _, kind := range []sidecar.RecordKind{sidecar.RecordKindSessionEntry, sidecar.RecordKindSessionBlob, sidecar.RecordKindModelCall,
		sidecar.RecordKindContext, sidecar.RecordKindCoverage} {
		if !slices.Contains(gone, kind) {
			t.Errorf("no %s was erased", kind)
		}
	}
	if gone, _ := testRecordEraseKinds(t, world, other.run.RunId); len(gone) != 0 {
		t.Fatalf("another run lost %v", gone)
	}
}

// The marks of a run's acts go with its conversation, whole or its session entries alone, and nothing is left that a device could ask about.
func TestRecordEraseRunTakesItsActMarks(t *testing.T) {
	for _, scope := range []sidecar.RecordEraseRunScope{sidecar.RecordEraseRunAll, sidecar.RecordEraseRunContext} {
		func() {
			t.Log(string(scope))
			world := newTestSessionAdminWorld(t)
			run, act := testSessionRun(), sha256.Sum256([]byte("a synthetic act"))
			harness := world.harness()
			if err := harness.ToolResult(run, "result", "", "a synthetic result"); err != nil {
				t.Fatal(err)
			}
			if err := harness.ActMark(run, "mark", "result", sidecar.SidecarActionAliasCreate, act[:]); err != nil {
				t.Fatal(err)
			}
			if err := harness.Wait(run); err != nil {
				t.Fatal(err)
			}
			if err := world.record.Flush(t.Context()); err != nil {
				t.Fatal(err)
			}
			open := func() [][]byte {
				t.Helper()
				view, err := world.world.device(true).open().SessionReader().Open(t.Context(), world.world.vaultId, run.RunId)
				if err != nil {
					t.Fatal(err)
				}
				return sidecar.OpenActHashesForTest(view)
			}
			if hashes := open(); len(hashes) != 1 || !bytes.Equal(hashes[0], act[:]) {
				t.Fatalf("another device reads the open acts %x", hashes)
			}
			if _, err := world.record.SessionPrune(t.Context(), &sidecar.SessionPruneSpec{RunId: &run.RunId, Scope: scope}, true, false); err != nil {
				t.Fatal(err)
			}
			if hashes := open(); len(hashes) != 0 {
				t.Errorf("after the erasure another device reads the open acts %x", hashes)
			}
			if _, stand := testRecordEraseKinds(t, world, run.RunId); slices.Contains(stand, sidecar.RecordKindSessionEntry) {
				t.Errorf("session entries stand: %v", stand)
			}
		}()
	}
}

// --context erases the run's session entries and blobs, its context, model call and coverage entries standing.
func TestRecordEraseContextOnly(t *testing.T) {
	world := newTestSessionAdminWorld(t)
	recorder := testRecordEraseRun(t, world)
	if _, err := world.record.SessionPrune(t.Context(), &sidecar.SessionPruneSpec{RunId: &recorder.run.RunId, Scope: sidecar.RecordEraseRunContext}, true, false); err != nil {
		t.Fatal(err)
	}
	gone, stand := testRecordEraseKinds(t, world, recorder.run.RunId)
	for _, kind := range gone {
		if kind != sidecar.RecordKindSessionEntry && kind != sidecar.RecordKindSessionBlob {
			t.Errorf("--context erased a %s", kind)
		}
	}
	for _, kind := range []sidecar.RecordKind{sidecar.RecordKindModelCall, sidecar.RecordKindContext, sidecar.RecordKindCoverage} {
		if !slices.Contains(stand, kind) {
			t.Errorf("the run's %s did not stand", kind)
		}
	}
	if slices.Contains(stand, sidecar.RecordKindSessionEntry) || slices.Contains(stand, sidecar.RecordKindSessionBlob) {
		t.Fatalf("session history stands: %v", stand)
	}
}

// --blobs-only erases the run's blobs alone, every node standing.
func TestRecordEraseBlobsOnly(t *testing.T) {
	world := newTestSessionAdminWorld(t)
	recorder := testRecordEraseRun(t, world)
	if _, err := world.record.SessionPrune(t.Context(), &sidecar.SessionPruneSpec{RunId: &recorder.run.RunId, Scope: sidecar.RecordEraseRunBlobs}, true, false); err != nil {
		t.Fatal(err)
	}
	gone, stand := testRecordEraseKinds(t, world, recorder.run.RunId)
	if len(gone) == 0 || slices.ContainsFunc(gone, func(kind sidecar.RecordKind) bool { return kind != sidecar.RecordKindSessionBlob }) {
		t.Fatalf("--blobs-only erased %v", gone)
	}
	if slices.Contains(stand, sidecar.RecordKindSessionBlob) || !slices.Contains(stand, sidecar.RecordKindSessionEntry) {
		t.Fatalf("after --blobs-only: %v", stand)
	}
}

// Erasing a session entry by id erases its parts' blobs; the plan, before anything is erased, lists them, the run's
// nodes left without their item, a same_as node and one sharing the part's blobs, the call whose context it cuts, and
// a run that continues it.
func TestRecordEraseNodeErasesItsBlobsAndListsSameAs(t *testing.T) {
	world := newTestSessionAdminWorld(t)
	run := testSessionRun()
	system := testSessionMessage("system", "", "system", "Read files.")
	big := strings.Repeat("the same large file ", 2048)
	first := testSessionToolResult("first", "system", "evs_read", big, "", &sidecar.SessionToolResult{Name: "evs_read", BuiltIn: true})
	// the same file read again: its part names the first's blobs
	second := testSessionToolResult("second", "first", "evs_read", big, "", &sidecar.SessionToolResult{Name: "evs_read", BuiltIn: true})
	// an item the run holds already: a same_as node
	repeated := &sidecar.SessionNode{Key: "repeated", ParentKey: "second", Type: sidecar.SessionNodeMessage, Item: []byte(`{"message":{"content":"again","role":"user"},"type":"message"}`)}
	again := &sidecar.SessionNode{Key: "again", ParentKey: "repeated", Type: sidecar.SessionNodeMessage, Item: []byte(`{"message":{"content":"again","role":"user"},"type":"message"}`)}
	journaled := world.journalNodes(run, system, first, second, repeated, again)
	if journaled[4].SameAs == nil {
		t.Fatal("the repeated item is no same_as node")
	}
	call := &protocol.CallContext{InputNodeId: journaled[4].NodeId.Bytes(), SystemNodeId: journaled[0].NodeId.Bytes(), RequestSha256: make([]byte, 32),
		Renderer: sidecar.SessionRendererHarness3}
	callRef := testRecordAppend(t, world.record, &sidecar.RecordDraft{Kind: sidecar.RecordKindModelCall, Source: sidecar.RecordSourceObserved, RunId: &run.RunId,
		Body: &protocol.ModelCallBody{Model: "local-test-model-high", Provider: "local", Route: sidecar.RecordModelCallRouteLocal, Context: call}})
	continuer := sidecar.NewId()
	testRecordAppend(t, world.record, &sidecar.RecordDraft{Kind: sidecar.RecordKindContext, Source: sidecar.RecordSourceObserved, RunId: &continuer,
		Body: &protocol.ContextBody{Stage: 2, Harness: sidecar.HarnessRunHarnessName, ContinuesRunId: run.RunId.Bytes(), ContinuesEntryId: journaled[4].Entry.EntryId.Bytes()}})
	// a helper of the run, and a helper of that one: both stay, and are named
	helper, below := sidecar.NewId(), sidecar.NewId()
	for _, started := range [][2]sidecar.Id{{below, helper}, {helper, run.RunId}} {
		testRecordAppend(t, world.record, &sidecar.RecordDraft{Kind: sidecar.RecordKindContext, Source: sidecar.RecordSourceObserved, RunId: &started[0],
			Body: &protocol.ContextBody{Stage: 1, Harness: sidecar.HarnessRunHarnessName, HelperOfRunId: started[1].Bytes()}})
	}
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	firstEntry := journaled[1].Entry.EntryId
	repeatedEntry := journaled[3].Entry.EntryId
	spec := &sidecar.SessionPruneSpec{EntryIds: []sidecar.Id{firstEntry, repeatedEntry}}
	plan, err := world.record.SessionPrunePlan(t.Context(), spec, false)
	if err != nil {
		t.Fatal(err)
	}
	blobs := 0
	for _, item := range plan.Items {
		if item.Kind == sidecar.RecordKindSessionBlob.String() {
			blobs += 1
		}
	}
	if blobs == 0 || len(plan.Items) != 2+blobs {
		t.Fatalf("the plan's items: %+v", plan.Items)
	}
	secondEntry, againEntry := journaled[2].Entry.EntryId, journaled[4].Entry.EntryId
	if !slices.Contains(plan.Impact.SameAs, secondEntry) || !slices.Contains(plan.Impact.SameAs, againEntry) {
		t.Fatalf("the plan's same_as: %v, not %s and %s", plan.Impact.SameAs, secondEntry, againEntry)
	}
	if !slices.Equal(plan.Impact.Calls, []sidecar.Id{callRef.EntryId}) || !slices.Equal(plan.Impact.Runs, []sidecar.Id{continuer}) {
		t.Fatalf("the plan's calls %v and runs %v", plan.Impact.Calls, plan.Impact.Runs)
	}
	if !slices.Equal(plan.Impact.Helpers, []sidecar.Id{helper, below}) {
		t.Fatalf("the plan's helpers %v, not %s and %s", plan.Impact.Helpers, helper, below)
	}
	if gone, _ := testRecordEraseKinds(t, world, run.RunId); len(gone) != 0 {
		t.Fatal("a plan erased something")
	}
	if _, err := world.record.SessionPrune(t.Context(), spec, true, false); err != nil {
		t.Fatal(err)
	}
	gone, _ := testRecordEraseKinds(t, world, run.RunId)
	if len(gone) != 2+blobs {
		t.Fatalf("erased %v", gone)
	}
	for _, entry := range testSessionCapRead(t, world, run.RunId) {
		if bytes.Equal(entry.EntryId.Bytes(), secondEntry.Bytes()) && entry.State.KeyGone() {
			t.Fatal("the node sharing the blobs was erased itself")
		}
	}
}

// A session is a run with those that it goes on from. One prune takes them all, the helpers' runs only when asked, and
// never a run that goes on from one of them: that is listed, and stays.
func TestSessionPruneTakesAWholeSession(t *testing.T) {
	world := newTestSessionAdminWorld(t)
	earlier, _ := testSessionCapRun(t, world, 1024)
	later, _ := testSessionCapRun(t, world, 1024)
	fork, _ := testSessionCapRun(t, world, 1024)
	helper, _ := testSessionCapRun(t, world, 1024)
	below, _ := testSessionCapRun(t, world, 1024)
	contextOf := func(runId sidecar.Id, body *protocol.ContextBody) {
		body.Harness = sidecar.HarnessRunHarnessName
		testRecordAppend(t, world.record, &sidecar.RecordDraft{Kind: sidecar.RecordKindContext, Source: sidecar.RecordSourceObserved, RunId: &runId, Body: body})
	}
	contextOf(later.run.RunId, &protocol.ContextBody{Stage: 2, ContinuesRunId: earlier.run.RunId.Bytes(), ContinuesEntryId: sidecar.NewId().Bytes()})
	contextOf(fork.run.RunId, &protocol.ContextBody{Stage: 2, ContinuesRunId: earlier.run.RunId.Bytes(), ContinuesEntryId: sidecar.NewId().Bytes()})
	contextOf(helper.run.RunId, &protocol.ContextBody{Stage: 1, HelperOfRunId: earlier.run.RunId.Bytes()})
	contextOf(below.run.RunId, &protocol.ContextBody{Stage: 1, HelperOfRunId: helper.run.RunId.Bytes()})
	// nothing was flushed: a plan of a run sends first what this device holds, so that nothing of it is left out
	alone, err := world.record.SessionPrunePlan(t.Context(), &sidecar.SessionPruneSpec{RunId: &later.run.RunId}, false)
	if err != nil {
		t.Fatal(err)
	}
	if alone.Unsent || !slices.Equal(alone.RunIds, []sidecar.Id{later.run.RunId}) {
		t.Fatalf("a run alone: unsent %v, runs %v", alone.Unsent, alone.RunIds)
	}
	session, err := world.record.SessionPrunePlan(t.Context(), &sidecar.SessionPruneSpec{RunId: &later.run.RunId, Session: true}, false)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(session.RunIds, []sidecar.Id{later.run.RunId, earlier.run.RunId}) || len(session.Items) <= len(alone.Items) {
		t.Fatalf("a session's runs %v with %d entries, %d of the run alone", session.RunIds, len(session.Items), len(alone.Items))
	}
	if !slices.Equal(session.Impact.Runs, []sidecar.Id{fork.run.RunId}) || !slices.Equal(session.Impact.Helpers, []sidecar.Id{helper.run.RunId, below.run.RunId}) {
		t.Fatalf("what stays: runs %v, helpers %v", session.Impact.Runs, session.Impact.Helpers)
	}
	whole, err := world.record.SessionPrunePlan(t.Context(), &sidecar.SessionPruneSpec{RunId: &later.run.RunId, Session: true, Helpers: true}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(whole.RunIds) != 4 || slices.Contains(whole.RunIds, fork.run.RunId) || len(whole.Impact.Helpers) != 0 {
		t.Fatalf("with its helpers: runs %v, helpers that stay %v", whole.RunIds, whole.Impact.Helpers)
	}
	entryIds := []sidecar.Id{}
	for _, item := range whole.Items {
		if item.Pending || item.Erased {
			t.Fatalf("a plan began something: %+v", item)
		}
		entryIds = append(entryIds, item.EntryId)
	}
	spec := &sidecar.SessionPruneSpec{EntryIds: entryIds}
	pruned, err := world.record.SessionPrune(t.Context(), spec, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(pruned.Erased) != len(entryIds) || pruned.PendingCount != 0 {
		t.Fatalf("%d of %d erased, %d pending", len(pruned.Erased), len(entryIds), pruned.PendingCount)
	}
	for _, runId := range whole.RunIds {
		if _, stand := testRecordEraseKinds(t, world, runId); len(stand) != 0 {
			t.Errorf("of run %s stand %v", runId, stand)
		}
	}
	if gone, _ := testRecordEraseKinds(t, world, fork.run.RunId); len(gone) != 0 {
		t.Errorf("a run that goes on from the session lost %v", gone)
	}
	// the same entries asked about again say what became of them, which is how a caller learns it whose answer was lost
	again, err := world.record.SessionPrunePlan(t.Context(), spec, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range again.Items {
		if !item.Erased || item.Pending {
			t.Errorf("after the erasure: %+v", item)
		}
	}
}

// A prune names one log and a reason that a person has.
func TestSessionPruneRefusesWhatItCannotTell(t *testing.T) {
	world := newTestSessionAdminWorld(t)
	recorder, _ := testSessionCapRun(t, world, 1024)
	vaultId := world.world.vaultId
	for _, spec := range []*sidecar.SessionPruneSpec{
		{RunId: &recorder.run.RunId, LogName: "somewhere"},
		{RunId: &recorder.run.RunId, LogId: &vaultId, LogName: sidecar.RecordLogNameVault},
		{RunId: &recorder.run.RunId, Reason: "retention"},
	} {
		if _, err := world.record.SessionPrunePlan(t.Context(), spec, false); !errors.Is(err, sidecar.ErrRecordEraseInvalid) {
			t.Errorf("the plan of %+v: %v", spec, err)
		}
		if _, err := world.record.SessionPrune(t.Context(), spec, true, false); !errors.Is(err, sidecar.ErrRecordEraseInvalid) {
			t.Errorf("the prune of %+v: %v", spec, err)
		}
	}
	if gone, _ := testRecordEraseKinds(t, world, recorder.run.RunId); len(gone) != 0 {
		t.Fatalf("a refused prune erased %v", gone)
	}
	byName, err := world.record.SessionPrunePlan(t.Context(), &sidecar.SessionPruneSpec{RunId: &recorder.run.RunId, LogName: sidecar.RecordLogNameVault}, false)
	if err != nil || byName.LogId != vaultId {
		t.Fatalf("the vault by its name: %v, %v", byName, err)
	}
}

// An entry that a redaction rewrote still has the rest of its words, so a plan counts it as one to erase, and the
// erasure takes them. Only then is it one that is erased.
func TestSessionPruneTakesWhatARedactionLeft(t *testing.T) {
	world := newTestRecordWorld(t)
	laptop := world.shareDevice(1, nil)
	world.admit(laptop.testRecordDevice)
	ref := laptop.write(testRecordNote(nil, "the violet key and the amber lamp"))[0]
	if err := laptop.list.JoinKeysForTest(laptop.list); err != nil {
		t.Fatal(err)
	}
	laptop.redact("violet key")
	testShareSettle(3, laptop)
	if entry := laptop.shown(ref.EntryId); entry.State != sidecar.RecordEntryRedacted {
		t.Fatalf("the entry reads %s after its redaction", entry.State)
	}
	spec := &sidecar.SessionPruneSpec{EntryIds: []sidecar.Id{ref.EntryId}}
	plan, err := laptop.record.SessionPrunePlan(t.Context(), spec, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Items) != 1 || plan.Items[0].Erased || plan.Items[0].Pending {
		t.Fatalf("the plan of a rewritten entry: %+v", plan.Items)
	}
	if _, err := laptop.record.SessionPrune(t.Context(), spec, true, false); err != nil {
		t.Fatal(err)
	}
	world.requireGone("amber lamp", laptop)
	if plan, err = laptop.record.SessionPrunePlan(t.Context(), spec, false); err != nil || len(plan.Items) != 1 || !plan.Items[0].Erased {
		t.Fatalf("after its erasure: %+v, %v", plan, err)
	}
}

// In the Team's record a plan says which entries another member's devices wrote, and an admin erases them for a
// moderator's reason. The author's own record has a Team's beside it, and says so.
func TestSessionPruneOfTheTeamsRecord(t *testing.T) {
	world := newTestTeamWorld(t)
	member, admin := world.memberDevice(true), world.adminDevice()
	repo := world.fixture.Repos[world.teamRecordId]
	repo.Admins = append(repo.Admins, admin.sidecarId)
	world.publish()
	memberRecord, adminRecord := member.open(), admin.open()
	filed := world.filesRun(memberRecord)
	world.ingest(adminRecord)
	spec := &sidecar.SessionPruneSpec{EntryIds: filed[1:2], LogName: sidecar.RecordLogNameTeam, Reason: sidecar.RecordErasureReasonNameModeration}
	plan, err := adminRecord.SessionPrunePlan(t.Context(), spec, false)
	if err != nil {
		t.Fatal(err)
	}
	if plan.LogId != world.teamRecordId || !plan.Team || plan.TeamKeeps || len(plan.Items) != 1 || !plan.Items[0].Other || plan.Items[0].Erased {
		t.Fatalf("the plan of another member's entry: %+v", plan)
	}
	pruned, err := adminRecord.SessionPrune(t.Context(), spec, true, false)
	if err != nil || !slices.Equal(pruned.Erased, filed[1:2]) {
		t.Fatalf("the prune: %+v, %v", pruned, err)
	}
	held := world.readTeam()
	if entry := held[filed[1]]; entry == nil || entry.State != sidecar.RecordEntryErased {
		t.Errorf("the entry reads as %+v", entry)
	}
	if entry := held[filed[0]]; entry == nil || entry.State != sidecar.RecordEntryLive {
		t.Errorf("an entry that wasn't named reads as %+v", entry)
	}
	if _, err := memberRecord.SessionPrunePlan(t.Context(), spec, false); !errors.Is(err, sidecar.ErrRecordEraseNotAdmin) {
		t.Errorf("a member who is no admin gets the plan: %v", err)
	}
}
