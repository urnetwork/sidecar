//go:build !sidecar_http

// An ERASE that nobody here can vouch for (record_hidden.go) on sidecartest's fakes: what it names is hidden and
// listed, and no pass of a device in good standing destroys it.

package sidecar_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A device's streams on which the ERASEs of eraserId are ones it can't vouch for, as a binding over evs says
// (evs_erase_judged.go).
type testHiddenStreams struct {
	sidecar.RecordStreams
	eraserId sidecar.Id
}

func (self *testHiddenStreams) ReadErasures(ctx context.Context, repoId sidecar.Id, afterVersion uint64) ([]*sidecar.RecordStreamErasure, error) {
	erasures, err := self.RecordStreams.ReadErasures(ctx, repoId, afterVersion)
	for _, erasure := range erasures {
		if erasure.EraserSidecarId == self.eraserId {
			erasure.Unchecked = true
		}
	}
	return erasures, err
}

// The vault with its owner's laptop and phone, both admins of it, and a depositor.
type testHiddenWorld struct {
	*testRecordWorld
	laptop    *testRecordDevice
	phone     *testRecordDevice
	depositor *testRecordDevice
}

func newTestHiddenWorld(t *testing.T) *testHiddenWorld {
	t.Helper()
	world := &testHiddenWorld{testRecordWorld: newTestRecordWorld(t)}
	world.laptop, _ = world.eraserDevice()
	world.phone, _ = world.eraserDevice()
	world.depositor = world.device(false)
	world.doubt(world.laptop)
	return world
}

// Has device vouch for none of the phone's ERASEs.
func (self *testHiddenWorld) doubt(device *testRecordDevice) {
	device.tap.RecordStreams = &testHiddenStreams{RecordStreams: device.tap.RecordStreams, eraserId: self.phone.sidecarId}
}

// The phone's ERASE of burnt's key alone, its note naming entryIds, as whoever holds its key can sign one.
func (self *testHiddenWorld) erase(burnt sidecar.Id, entryIds ...sidecar.Id) {
	self.t.Helper()
	item := testEraseStored(self.testRecordWorld, self.laptop.sidecarId)[burnt]
	if item == nil {
		self.t.Fatal("no stored entry to burn")
	}
	erasureId := sidecar.NewId()
	body := &protocol.ErasureBody{ErasureId: erasureId.Bytes(), Reason: uint32(sidecar.RecordErasureReasonPerson)}
	for _, entryId := range entryIds {
		body.EntryIds = append(body.EntryIds, entryId.Bytes())
	}
	note, err := proto.Marshal(body)
	if err != nil {
		self.t.Fatal(err)
	}
	if _, err := self.streams.For(self.phone.sidecarId).Erase(self.t.Context(), self.vaultId, &sidecar.RecordStreamErase{
		PushId: sidecar.NewId(), ErasureId: erasureId, Complete: true, SealedNote: note,
		Keys: []*sidecar.RecordSlotKey{{SlotId: item.slotId, KeyIndex: item.keyIndex}},
	}); err != nil {
		self.t.Fatal(err)
	}
}

// The state of entryId on record's reader, which must hold it, with whether its text is there.
func (self *testHiddenWorld) state(record *sidecar.SidecarRecord, entryId sidecar.Id) (sidecar.RecordEntryState, bool) {
	self.t.Helper()
	if err := record.Reader().Sync(self.t.Context(), self.vaultId); err != nil {
		self.t.Fatal(err)
	}
	entry, ok := record.Reader().Entry(self.vaultId, entryId)
	if !ok {
		self.t.Fatalf("the reader lost entry %s", entryId)
	}
	return entry.State, entry.Body != nil
}

// What the ERASE names is hidden and listed by its eraser, and no late pass, ingest, base or new device loses it: its
// key and its file stand. A policy it names goes on as it was. The person's own erasure then erases for good.
func TestRecordEraseNobodyVouchesForHidesAndDestroysNothing(t *testing.T) {
	ctx := t.Context()
	world := newTestHiddenWorld(t)
	record := world.laptop.open()
	burnt := testRecordAppend(t, record, testRecordNote(nil, "burnt")).EntryId
	kept := testRecordAppend(t, record, testRecordNote(nil, "kept")).EntryId
	other := testRecordAppend(t, record, testRecordNote(nil, "other")).EntryId
	policy := testRetentionSet(t, record, &sidecar.RecordRetentionSetArgs{
		LogId: world.vaultId, Class: sidecar.RecordClassCoordination, KeepDays: 30, Confirmed: true,
	}).EntryId
	depositorRecord := world.depositor.open()
	deposited := testRecordAppend(t, depositorRecord, testRecordNote(nil, "deposited")).EntryId
	if err := depositorRecord.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	world.erase(burnt, burnt, kept, policy, deposited)

	record = world.laptop.open()
	if state, text := world.state(record, burnt); state != sidecar.RecordEntryErased || text {
		t.Errorf("the entry whose key is gone reads %s", state)
	}
	if state, text := world.state(record, kept); state != sidecar.RecordEntryHidden || text {
		t.Errorf("the entry the ERASE names reads %s, its text shown: %t", state, text)
	}
	if state, text := world.state(record, other); state != sidecar.RecordEntryLive || !text {
		t.Errorf("the entry beside it reads %s", state)
	}
	if state, text := world.state(record, policy); state != sidecar.RecordEntryLive || !text {
		t.Errorf("the policy the ERASE names reads %s", state)
	}

	// the deposit is taken in with the rest, and hidden
	testRecordIngest(t, record, world.testRecordWorld)
	if err := record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	testRecordIngest(t, record, world.testRecordWorld)
	if deposits := world.waitingDeposits(world.laptop, world.depositor.sidecarId); len(deposits) != 0 {
		t.Errorf("%d deposits left", len(deposits))
	}
	if state, text := world.state(record, deposited); state != sidecar.RecordEntryHidden || text {
		t.Errorf("the deposited entry reads %s", state)
	}

	// the passes of a device in good standing
	if results, err := record.Eraser().EraseLateCopies(ctx, world.vaultId); err != nil || len(results) != 0 {
		t.Errorf("the late pass went on from %d erasures: %v", len(results), err)
	}
	base := &testRetentionBase{}
	record.Retention().SetBase(base.base)
	if removed, err := record.Retention().Base(ctx, world.vaultId); err != nil || removed != 0 {
		t.Errorf("the BASE removed %d files: %v", removed, err)
	}
	stored := testEraseStored(world.testRecordWorld, world.laptop.sidecarId)
	for _, entryId := range []sidecar.Id{kept, policy, deposited} {
		if item := stored[entryId]; item == nil || item.body == nil {
			t.Errorf("entry %s opens no more in its stream", entryId)
		}
	}
	counts := record.Reader().HiddenCounts(world.vaultId)
	if len(counts) != 1 || counts[0].EraserSidecarId != world.phone.sidecarId || !testSameIds(counts[0].EntryIds, kept, deposited) ||
		!testSameIds(counts[0].ShownEntryIds, policy) {
		t.Fatalf("listed for review: %+v", counts)
	}

	// a device set up anew finds each
	tablet := world.device(true)
	world.doubt(tablet)
	tabletRecord := tablet.open()
	for _, entryId := range []sidecar.Id{kept, deposited} {
		if state, _ := world.state(tabletRecord, entryId); state != sidecar.RecordEntryHidden {
			t.Errorf("entry %s reads %s on a new device", entryId, state)
		}
	}

	// the person's own erasure
	if result, err := record.Eraser().Erase(ctx, &sidecar.RecordEraseArgs{
		LogId: world.vaultId, EntryIds: counts[0].EntryIds, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
	}); err != nil || len(result.Erased) != 2 {
		t.Fatalf("the person's erasure: %+v, %v", result, err)
	}
	if counts := record.Reader().HiddenCounts(world.vaultId); len(counts) != 1 || len(counts[0].EntryIds) != 0 {
		t.Errorf("still listed after the person erased them: %+v", counts)
	}
	if state, _ := world.state(tabletRecord, kept); state != sidecar.RecordEntryErased {
		t.Errorf("the entry the person erased reads %s on the other device", state)
	}
	if item := testEraseStored(world.testRecordWorld, world.laptop.sidecarId)[kept]; item == nil || item.body != nil {
		t.Error("the person's erasure left the body open")
	}
}

// A run's page says which of its nodes an ERASE hides that nobody vouches for, and whose it is, with no text of it. The
// person's own erasure of that node ends it for good, and the page then says so.
func TestSessionPageNamesWhoseErasureHidesANode(t *testing.T) {
	ctx := t.Context()
	world := newTestHiddenWorld(t)
	record := world.laptop.open()
	burnt := testRecordAppend(t, record, testRecordNote(nil, "burnt")).EntryId
	runId := sidecar.NewId()
	hidden := testRecordAppend(t, record, testSessionDraft(&runId, "what the phone erased")).EntryId
	shown := testRecordAppend(t, record, testSessionDraft(&runId, "what it left")).EntryId
	if err := record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	world.erase(burnt, burnt, hidden)

	record = world.laptop.open()
	nodes := func() map[sidecar.Id]*sidecar.SessionPageNode {
		t.Helper()
		if err := record.Reader().Sync(ctx, world.vaultId); err != nil {
			t.Fatal(err)
		}
		page, err := record.SessionReader().Page(ctx, &sidecar.SessionPageArgs{RunId: runId, NodeCount: 4})
		if err != nil {
			t.Fatal(err)
		}
		nodes := map[sidecar.Id]*sidecar.SessionPageNode{}
		for _, node := range page.Nodes {
			nodes[node.EntryId] = node
		}
		if len(nodes) != 2 {
			t.Fatalf("the page has %d nodes", len(nodes))
		}
		return nodes
	}
	read := nodes()
	if node := read[hidden]; node.State != sidecar.RecordEntryHidden || node.HiddenBy == nil || *node.HiddenBy != world.phone.sidecarId || node.Item != nil {
		t.Errorf("the node that the phone erased reads %+v", node)
	}
	if node := read[shown]; node.State != sidecar.RecordEntryLive || node.HiddenBy != nil {
		t.Errorf("the node beside it reads %+v", node)
	}
	if result, err := record.Eraser().Erase(ctx, &sidecar.RecordEraseArgs{
		LogId: world.vaultId, EntryIds: []sidecar.Id{hidden}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
	}); err != nil || len(result.Erased) != 1 {
		t.Fatalf("the person's erasure: %+v, %v", result, err)
	}
	if node := nodes()[hidden]; node.State != sidecar.RecordEntryErased || node.HiddenBy != nil || node.Item != nil {
		t.Errorf("the node that the person erased reads %+v", node)
	}
}

// Whether ids are want, in any order.
func testSameIds(ids []sidecar.Id, want ...sidecar.Id) bool {
	return len(ids) == len(want) && !slices.ContainsFunc(want, func(id sidecar.Id) bool { return !slices.Contains(ids, id) })
}

// An erasure the phone began and did not end is not taken up by another admin, whose CUT would destroy the documents
// of what it names.
func TestRecordResumeOthersLeavesAnErasureNobodyVouchesFor(t *testing.T) {
	ctx := t.Context()
	world := newTestHiddenWorld(t)
	index := sidecar.NewRecordEraseTestIndex(t, protocol.RepoKind_REPO_KIND_VAULT, world.laptop.sidecarId, world.phone.sidecarId)
	record := testEraseIndexOpen(world.laptop, index)
	note := testRecordAppend(t, record, testRecordNote(nil, "kept")).EntryId
	if err := record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	phoneRecord := testEraseIndexOpen(world.phone, index)
	index.FailNext("cut", errTestEraseIndexKilled)
	if _, err := phoneRecord.Eraser().Erase(ctx, &sidecar.RecordEraseArgs{
		LogId: world.vaultId, EntryIds: []sidecar.Id{note}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
	}); !errors.Is(err, errTestEraseIndexKilled) {
		t.Fatalf("the phone's erasure killed before its CUT: %v", err)
	}
	repo := world.fixture.Repos[world.vaultId]
	repo.Admins = removeTestId(repo.Admins, world.phone.sidecarId)
	world.publish()
	calls := len(index.Calls())
	if results, err := record.Eraser().ResumeOthers(ctx, world.vaultId); err != nil || len(results) != 0 {
		t.Errorf("the laptop took up %d erasures of the phone: %v", len(results), err)
	}
	if after := index.Calls(); len(after) != calls {
		t.Errorf("the index was asked %v for them", after[calls:])
	}
}

// A vault with an entry such an ERASE hides is not merged: carried it would show again, and its header alone would
// lose it.
func TestRecordMergeRefusesAVaultWithHiddenEntries(t *testing.T) {
	ctx := t.Context()
	merge := newTestRecordMerge(t)
	world := &testHiddenWorld{testRecordWorld: merge.source}
	world.laptop, _ = world.eraserDevice()
	world.phone, _ = world.eraserDevice()
	merge.know(world.laptop, world.phone)
	record := world.laptop.open()
	burnt := testRecordAppend(t, record, testRecordNote(nil, "burnt")).EntryId
	kept := testRecordAppend(t, record, testRecordNote(nil, "kept")).EntryId
	if err := record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	world.erase(burnt, kept)
	args := merge.transferArgs()
	args.Source = &testHiddenStreams{RecordStreams: args.Source, eraserId: world.phone.sidecarId}
	if result, err := sidecar.RecordMergeVault(ctx, args); !errors.Is(err, sidecar.ErrStorageMergeRefused) {
		t.Fatalf("a merge of a vault with a hidden entry: %+v, %v", result, err)
	}
	if standing := merge.standing(); standing != 0 {
		t.Errorf("the refused merge left %d deposits", standing)
	}
}

// The erasure entry of a device removed as compromised hides what it names, whatever its pin says, since the pin is
// its writer's to pick. The text stays, and the review names the device with the entry.
func TestRecordErasureEntryOfACompromisedWriterHides(t *testing.T) {
	ctx := t.Context()
	world := newTestHiddenWorld(t)
	record := world.laptop.open()
	kept := testRecordAppend(t, record, testRecordNote(nil, "kept")).EntryId
	if err := record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	erasureId := sidecar.NewId()
	world.phone.pushHand([]uint64{1}, []*sidecar.RecordSealedEntry{world.phone.handChain().sealMessage(sidecar.RecordKindErasure, &protocol.ErasureBody{
		ErasureId: erasureId.Bytes(), EntryIds: [][]byte{kept.Bytes()}, Reason: uint32(sidecar.RecordErasureReasonPerson),
	})}, nil)
	world.publish()
	world.fixture.CompromisedSince = map[sidecar.Id]uint64{world.phone.sidecarId: world.auth.Tip().Pin().GetVersion() + 1}
	world.publish()
	record = world.laptop.open()
	if state, _ := world.state(record, kept); state != sidecar.RecordEntryHidden {
		t.Fatalf("the entry reads %s", state)
	}
	// nobody erases it: no pass goes on from the entry, and the text is there for a person who keeps it
	if results, err := record.Eraser().EraseLateCopies(ctx, world.vaultId); err != nil || len(results) != 0 {
		t.Errorf("the late pass went on from %d erasures: %v", len(results), err)
	}
	if results, err := record.Eraser().ResumeOthers(ctx, world.vaultId); err != nil || len(results) != 0 {
		t.Errorf("%d erasures of the phone's were taken up: %v", len(results), err)
	}
	if item := testEraseStored(world.testRecordWorld, world.laptop.sidecarId)[kept]; item == nil || item.body == nil {
		t.Error("the entry opens no more in its stream")
	}
	tablet := world.device(true).open()
	if state, _ := world.state(tablet, kept); state != sidecar.RecordEntryHidden {
		t.Errorf("the entry reads %s on a new device", state)
	}
	for _, reader := range []*sidecar.RecordReader{record.Reader(), tablet.Reader()} {
		if counts := reader.HiddenCounts(world.vaultId); len(counts) != 1 || counts[0].EraserSidecarId != world.phone.sidecarId || !testSameIds(counts[0].EntryIds, kept) {
			t.Errorf("listed for review: %+v", counts)
		}
	}
}
