//go:build !sidecar_http && !ios_extension

// record_merge.go's vault merge (D-RECORD-16; RECORD.md section 4.1; §11.12's vault row, §11.13.1's boundary row,
// D-EVS-82) and a writer away from its holder (section 4.1's where-a-log-lives row; §11.11) on sidecartest's streams:
// an island's vault merged into the network store's by a device that reads the first and writes and administers the
// second, every entry kept once, in time order, with its bytes, signature and chain under a new key slot, a deposit no
// ingester took among them; merged entries read with their source's log_id and no pin judged, once the merge's
// EvsMoved closes their stream; a source log_id refused anywhere else, with its alarm; an erased entry staying erased,
// and a merged erasure entry erasing nothing the destination's own writers wrote; and a writer whose holder is away
// sealing and journaling as always, its push waiting under its push id, no seq burned, no alarm. And a merged history
// whose merge's device was removed: read on by who held it, refused to who did not, until another vouches. External, as
// record_writer_test.go.

package sidecar_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// One member's two vaults, the source an island's and the destination the network store's, their clocks kept
// together, and the device that drives their merge: a reader of the source, a consented writer and repo admin of the
// destination.
type testRecordMerge struct {
	t           *testing.T
	source      *testRecordWorld
	destination *testRecordWorld
	driver      *testRecordDevice
	migrationId sidecar.Id
	genesis     []byte
	// the source's rights, nil for the source world's
	sourceAuth func() sidecar.RecordAuthView
	// the merge's scratch, kept across runs as the mover's sealed store is
	store sidecar.SidecarStore
	// the record's directory that the driver wrote the source from, nil for none (transferArgs)
	sourceRecord sidecar.SidecarStore

	stateLock sync.Mutex
	alarms    []*sidecar.RecordAlarm
}

func newTestRecordMerge(t *testing.T) *testRecordMerge {
	t.Helper()
	source := newTestRecordWorld(t)
	destination := newTestRecordWorld(t)
	destination.memberId = source.memberId
	destination.fixture.Vaults = map[sidecar.Id]sidecar.Id{source.memberId: destination.vaultId}
	destination.publish()
	driver := destination.device(true)
	repo := destination.fixture.Repos[destination.vaultId]
	repo.Admins = append(repo.Admins, driver.sidecarId)
	err := destination.streams.Grant(destination.vaultId, driver.sidecarId, sidecartest.RecordStreamsScope{Read: true, Write: true, Deposit: true, Admin: true})
	if err != nil {
		t.Fatal(err)
	}
	destination.publish()
	source.fixture.IdentityKeys[driver.sidecarId] = sidecartest.IdentityPublicKeyOf(driver.key)
	source.fixture.Members[driver.sidecarId] = source.memberId
	sourceRepo := source.fixture.Repos[source.vaultId]
	sourceRepo.Readers = append(sourceRepo.Readers, driver.sidecarId)
	if err := source.streams.Grant(source.vaultId, driver.sidecarId, sidecartest.RecordStreamsScope{Read: true}); err != nil {
		t.Fatal(err)
	}
	source.publish()
	store, err := sidecartest.NewFakeStore().Root().Directory("mover", "mover")
	if err != nil {
		t.Fatal(err)
	}
	return &testRecordMerge{
		t:           t,
		source:      source,
		destination: destination,
		driver:      driver,
		migrationId: sidecar.NewId(),
		genesis:     bytes.Repeat([]byte{0x47}, 32),
		store:       store,
	}
}

// Makes each device known to the destination's state: its identity key and its member, and no right there.
func (self *testRecordMerge) know(devices ...*testRecordDevice) {
	for _, device := range devices {
		self.destination.fixture.IdentityKeys[device.sidecarId] = sidecartest.IdentityPublicKeyOf(device.key)
		self.destination.fixture.Members[device.sidecarId] = self.destination.memberId
	}
	self.destination.publish()
}

// Moves both clocks on together.
func (self *testRecordMerge) advance(duration time.Duration) {
	self.source.clock.Advance(duration)
	self.destination.clock.Advance(duration)
}

// The merge, through destination as the driver reaches the destination's vault (its own reach when nil).
func (self *testRecordMerge) run(destination sidecar.RecordStreams) (*sidecar.RecordVaultMergeResult, error) {
	if destination == nil {
		destination = self.destination.streams.For(self.driver.sidecarId)
	}
	sourceAuth := self.sourceAuth
	if sourceAuth == nil {
		sourceAuth = func() sidecar.RecordAuthView { return self.source.auth.Tip() }
	}
	return sidecar.RecordMergeVault(self.t.Context(), &sidecar.RecordVaultMergeArgs{
		MigrationId:         self.migrationId,
		SidecarId:           self.driver.sidecarId,
		SourceLogId:         self.source.vaultId,
		Source:              self.source.streams.For(self.driver.sidecarId),
		SourceAuth:          sourceAuth,
		DestinationLogId:    self.destination.vaultId,
		Destination:         destination,
		DestinationAuth:     func() sidecar.RecordAuthView { return self.destination.auth.Tip() },
		SourceGenesisSha256: self.genesis,
		Sign:                self.driver.sign,
		Store:               self.store,
		Settings:            sidecar.DefaultSidecarSettings().Record,
		Clock:               self.destination.clock,
		Alarm: func(alarm *sidecar.RecordAlarm) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.alarms = append(self.alarms, alarm)
		},
	})
}

// The merge's alarms so far, by reason.
func (self *testRecordMerge) reasons() []sidecar.SidecarRecordAlarm {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	reasons := []sidecar.SidecarRecordAlarm{}
	for _, alarm := range self.alarms {
		reasons = append(reasons, alarm.Reason)
	}
	return reasons
}

// The destination's merge streams, as its reader reaches them.
func (self *testRecordMerge) mergeStreams() sidecar.RecordMergeStreams {
	return self.destination.streams.For(self.destination.readerId).(sidecar.RecordMergeStreams)
}

// The deposits standing on the merge's ref.
func (self *testRecordMerge) standing() int {
	self.t.Helper()
	count := 0
	err := self.mergeStreams().ReadMergeDeposits(self.t.Context(), self.destination.vaultId, self.driver.sidecarId, self.migrationId, func(deposit *sidecar.RecordStreamDepositVersion) error {
		count += 1
		return nil
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return count
}

// The merge's stream head, nil while none stands.
func (self *testRecordMerge) head() *sidecar.RecordMergeHead {
	self.t.Helper()
	heads, err := self.mergeStreams().MergedStreams(self.t.Context(), self.destination.vaultId)
	if err != nil {
		self.t.Fatal(err)
	}
	for _, head := range heads {
		if head.SidecarId == self.driver.sidecarId && head.MigrationId == self.migrationId {
			return head
		}
	}
	return nil
}

// The destination's streams as a kill leaves them: the first failClose closes and failConsume CONSUMEs of the merge
// fail before they reach evs, as a kill just before each would.
type testRecordMergeTap struct {
	sidecar.RecordStreams
	sidecar.RecordMergeStreams

	stateLock   sync.Mutex
	failClose   int
	failConsume int
	readMerged  func([]*sidecar.RecordStreamVersion) []*sidecar.RecordStreamVersion
}

var errTestRecordMergeKilled = errors.New("the merge was killed")

func newTestRecordMergeTap(streams sidecar.RecordStreams) *testRecordMergeTap {
	return &testRecordMergeTap{RecordStreams: streams, RecordMergeStreams: streams.(sidecar.RecordMergeStreams)}
}

// Whether this call fails, counting it off.
func (self *testRecordMergeTap) fails(count *int) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if *count <= 0 {
		return false
	}
	*count -= 1
	return true
}

func (self *testRecordMergeTap) CloseMerged(ctx context.Context, repoId sidecar.Id, migrationId sidecar.Id, moved []byte, writerKeys [][]byte) error {
	if self.fails(&self.failClose) {
		return errTestRecordMergeKilled
	}
	return self.RecordMergeStreams.CloseMerged(ctx, repoId, migrationId, moved, writerKeys)
}

func (self *testRecordMergeTap) ConsumeMerge(ctx context.Context, repoId sidecar.Id, migrationId sidecar.Id, consume *sidecar.RecordStreamConsume) (*sidecar.RecordStreamCommit, error) {
	if self.fails(&self.failConsume) {
		return nil, errTestRecordMergeKilled
	}
	return self.RecordMergeStreams.ConsumeMerge(ctx, repoId, migrationId, consume)
}

func (self *testRecordMergeTap) ReadMerged(ctx context.Context, repoId sidecar.Id, sidecarId sidecar.Id, migrationId sidecar.Id, afterVersion uint64) ([]*sidecar.RecordStreamVersion, error) {
	versions, err := self.RecordMergeStreams.ReadMerged(ctx, repoId, sidecarId, migrationId, afterVersion)
	if err == nil && self.readMerged != nil {
		versions = self.readMerged(versions)
	}
	return versions, err
}

// A note's text as a reader holds it, "" for one with no body.
func testRecordMergeText(t *testing.T, entry *sidecar.RecordReadEntry) string {
	t.Helper()
	if entry.Body == nil || entry.Kind() != sidecar.RecordKindNote {
		return ""
	}
	body := &protocol.CoordinationBody{}
	if err := proto.Unmarshal(entry.Body, body); err != nil {
		t.Fatal(err)
	}
	return body.GetText()
}

// The entries among entries merged from sourceLogId, in the reader's order.
func testRecordMerged(entries []*sidecar.RecordReadEntry, sourceLogId sidecar.Id) []*sidecar.RecordReadEntry {
	merged := []*sidecar.RecordReadEntry{}
	for _, entry := range entries {
		if logId, ok := entry.SourceLogId(); ok && logId == sourceLogId {
			merged = append(merged, entry)
		}
	}
	return merged
}

// Pushes entries as writer to its own stream of world's vault at counters, each keyed by its row: pushHand's push, to
// a vault other than the writer's own world's.
func testRecordPushTo(t *testing.T, world *testRecordWorld, writer *testRecordDevice, counters []uint64, entries []*sidecar.RecordSealedEntry) {
	t.Helper()
	push := &sidecar.RecordStreamPush{
		PushId:          sidecar.NewId(),
		WriterSidecarId: writer.sidecarId,
		SlotId:          sidecar.NewId(),
		AuthPin:         world.auth.Tip().Pin(),
	}
	for index, sealed := range entries {
		path, err := sidecar.RecordStreamPath(counters[index])
		if err != nil {
			t.Fatal(err)
		}
		push.SlotRows = append(push.SlotRows, &sidecar.RecordSlotRow{KeyIndex: uint32(index), Row: sealed.SlotRow(uint32(index)).Row})
		push.Entries = append(push.Entries, &sidecar.RecordStreamEntry{Path: path, Entry: sidecar.BlobOf(sealed.EntryBytes(&push.SlotId, uint32(index)))})
	}
	if _, err := world.streams.For(writer.sidecarId).Append(t.Context(), world.vaultId, push); err != nil {
		t.Fatal(err)
	}
}

// Puts a third vault's entry on the merge ref, its writer known to the destination.
func (self *testRecordMerge) depositForeign() {
	self.t.Helper()
	stranger := newTestRecordWorld(self.t).device(true)
	self.know(stranger)
	foreign := stranger.handChain().seal("a third vault's")
	batchBytes, err := proto.Marshal(&protocol.RecordDepositBatch{Entries: []*protocol.RecordDeposit{foreign.Deposit()}})
	if err != nil {
		self.t.Fatal(err)
	}
	driverMerge := self.destination.streams.For(self.driver.sidecarId).(sidecar.RecordMergeStreams)
	_, err = driverMerge.MergeDeposit(self.t.Context(), self.destination.vaultId, self.migrationId, &sidecar.RecordStreamDeposit{
		PushId:             sidecar.NewEvsPushId(),
		DepositorSidecarId: self.driver.sidecarId,
		DepositId:          sidecar.NewId(),
		Batch:              sidecar.BlobOf(batchBytes),
		AuthPin:            self.destination.auth.Tip().Pin(),
	})
	if err != nil {
		self.t.Fatal(err)
	}
}

// Seals a person's erasure entry naming entryIds as the hand chain's next entry, as record_erase.go's step 7 writes
// one.
func (self *testRecordHandChain) sealErasure(entryIds ...sidecar.Id) *sidecar.RecordSealedEntry {
	self.device.t.Helper()
	body := &protocol.ErasureBody{ErasureId: sidecar.NewId().Bytes(), Reason: uint32(sidecar.RecordErasureReasonPerson)}
	for _, entryId := range entryIds {
		body.EntryIds = append(body.EntryIds, entryId.Bytes())
	}
	sealed, err := sidecar.RecordSeal(self.env, &sidecar.RecordSealArgs{
		LogId:         self.device.world.vaultId,
		Kind:          sidecar.RecordKindErasure,
		Source:        sidecar.RecordSourceApprover,
		TimeMillis:    self.device.world.clock.Now().UnixMilli(),
		PolicyVersion: self.device.world.auth.Tip().Pin().GetVersion(),
		Body:          body,
	})
	if err != nil {
		self.device.t.Fatal(err)
	}
	return sealed
}

// §11.12's vault row: every entry of the source, two writers' interleaved, a depositor's an ingester took and one no
// ingester took, deposited on the merge ref in time order and ingested once into the driver's merge stream, each with
// the bytes, signature and chain it was written with, under a new key slot; the EvsMoved closes the stream and the
// merge ref is left empty; a reader of the destination holds the source's entries beside the destination's own, with
// no alarm; and a run after the close writes nothing.
func TestRecordVaultMergeKeepsEveryEntryInTimeOrder(t *testing.T) {
	ctx := t.Context()
	merge := newTestRecordMerge(t)
	source := merge.source
	first := source.device(true)
	second := source.device(true)
	depositor := source.device(false)
	merge.know(first, second, depositor)
	firstRecord := first.open()
	secondRecord := second.open()
	depositorRecord := depositor.open()
	write := func(record *sidecar.SidecarRecord, text string) {
		t.Helper()
		testRecordAppend(t, record, testRecordNote(nil, text))
		if err := record.Flush(ctx); err != nil {
			t.Fatal(err)
		}
		merge.advance(time.Second)
	}
	write(firstRecord, "first 1")
	write(secondRecord, "second 1")
	write(firstRecord, "first 2")
	write(depositorRecord, "taken")
	write(secondRecord, "second 2")
	testRecordIngest(t, firstRecord, source)
	if err := firstRecord.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	// the pass after the push consumes what it filed
	testRecordIngest(t, firstRecord, source)
	write(depositorRecord, "waiting")
	if deposits := source.waitingDeposits(first, depositor.sidecarId); len(deposits) != 1 {
		t.Fatalf("%d deposits wait in the source", len(deposits))
	}
	own := merge.destination.device(true)
	ownRecord := own.open()
	testRecordAppend(t, ownRecord, testRecordNote(nil, "own"))
	if err := ownRecord.Flush(ctx); err != nil {
		t.Fatal(err)
	}

	result, err := merge.run(nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.Deposited != 6 || result.HeaderOnly != 0 || result.Held != 0 || result.Filed != 6 || result.Refused != 0 || result.Version == 0 {
		t.Fatalf("the merge did %+v", result)
	}
	if head := merge.head(); head == nil || head.Moved == nil || head.Version != result.Version {
		t.Fatalf("the merge stream stands at %+v", head)
	}
	if standing := merge.standing(); standing != 0 {
		t.Fatalf("%d merge deposits left standing", standing)
	}

	sourceEntries := map[sidecar.Id]*sidecar.RecordReadEntry{}
	for _, entry := range source.newReader(nil, nil).sync(t, source) {
		sourceEntries[entry.EntryId] = entry
	}
	reader := merge.destination.newReader(nil, nil)
	entries := reader.sync(t, merge.destination)
	merged := testRecordMerged(entries, source.vaultId)
	texts := []string{}
	for index, entry := range merged {
		texts = append(texts, testRecordMergeText(t, entry))
		if entry.State != sidecar.RecordEntryLive || entry.LogId != merge.destination.vaultId {
			t.Errorf("merged entry %d reads %s in %s", index, entry.State, entry.LogId)
		}
		if 0 < index && entry.Header.Header.GetTimeMillis() < merged[index-1].Header.Header.GetTimeMillis() {
			t.Errorf("merged entry %d is earlier than the one before it", index)
		}
		copies := entry.Copies
		if len(copies) != 1 || copies[0].StreamSidecarId != sidecar.RecordMergeStreamId(merge.driver.sidecarId, merge.migrationId) {
			t.Errorf("merged entry %d sits in %d copies", index, len(copies))
		}
		original, ok := sourceEntries[entry.EntryId]
		if !ok {
			// the deposit no ingester took, which no reader of the source holds
			continue
		}
		if !bytes.Equal(entry.SignedBytes, original.SignedBytes) || entry.Leaf != original.Leaf {
			t.Errorf("merged entry %d changed its bytes", index)
		}
		if len(copies) == 1 && copies[0].SlotId == original.Copies[0].SlotId {
			t.Errorf("merged entry %d kept its source's key slot", index)
		}
	}
	if want := []string{"first 1", "second 1", "first 2", "taken", "second 2", "waiting"}; !slices.Equal(texts, want) {
		t.Fatalf("the merge holds %v", texts)
	}
	owned := 0
	for _, entry := range entries {
		if _, other := entry.SourceLogId(); !other && testRecordMergeText(t, entry) == "own" && entry.State == sidecar.RecordEntryLive {
			owned += 1
		}
	}
	if owned != 1 || len(entries) != len(merged)+1 {
		t.Fatalf("the destination reads %d entries beside the merge's, its own %d times", len(entries)-len(merged), owned)
	}
	if reasons := reader.reasons(); len(reasons) != 0 {
		t.Fatalf("the destination's reader alarmed %v", reasons)
	}
	if reasons := merge.reasons(); len(reasons) != 0 {
		t.Fatalf("the merge alarmed %v", reasons)
	}

	again, err := merge.run(nil)
	if err != nil {
		t.Fatal(err)
	}
	if again.Deposited != 0 || again.Filed != 0 || again.Version != result.Version {
		t.Fatalf("a run after the close did %+v", again)
	}
}

// The device that drove the merge is removed (record_merge_vouch.go). A reader that holds the merged entries reads on
// without an alarm, also after a restart; a device admitted later refuses them, with an alarm and a log it calls
// incomplete, as long as nobody else stands for them; and once another of the member's devices vouches for the very
// boundary the first one signed, it reads them whole. A vouch by a device that administers nothing changes nothing.
func TestRecordMergedVaultOutlivesTheDeviceThatMergedIt(t *testing.T) {
	merge := newTestRecordMerge(t)
	world := merge.destination
	writer := merge.source.device(true)
	merge.know(writer)
	record := writer.open()
	testRecordAppend(t, record, testRecordNote(nil, "kept"))
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := merge.run(nil); err != nil {
		t.Fatal(err)
	}
	// what a reader over store holds of the merge, and whether it calls the log whole
	holds := func(store sidecar.SidecarStore) (*testRecordReader, []string, bool) {
		t.Helper()
		reader := world.newReader(store, nil)
		texts := []string{}
		for _, entry := range testRecordMerged(reader.sync(t, world), merge.source.vaultId) {
			texts = append(texts, testRecordMergeText(t, entry))
		}
		view, err := reader.reader.ViewSyncedForTest(t.Context(), world.vaultId)
		if err != nil || view == nil {
			t.Fatalf("a view of the log: %v", err)
		}
		return reader, texts, view.Complete
	}
	held, texts, complete := holds(nil)
	if !slices.Equal(texts, []string{"kept"}) || !complete || len(held.reasons()) != 0 {
		t.Fatalf("while its device stands the merge reads %v, whole %t, alarms %v", texts, complete, held.reasons())
	}

	laptop, tablet := world.device(true), world.device(true)
	repo := world.fixture.Repos[world.vaultId]
	repo.Admins = []sidecar.Id{laptop.sidecarId}
	for _, device := range []*testRecordDevice{laptop, tablet} {
		// evs takes a vouch from both, so that a reader has to tell them apart
		scope := sidecartest.RecordStreamsScope{Read: true, Write: true, Deposit: true, Admin: true}
		if err := world.streams.Grant(world.vaultId, device.sidecarId, scope); err != nil {
			t.Fatal(err)
		}
	}
	world.publish()
	vouch := func(device *testRecordDevice) {
		t.Helper()
		head := merge.head()
		moved, err := sidecar.SignEvsMoved(device.sign, &sidecar.EvsMovedArgs{
			RepoId: world.vaultId, RefId: head.RefId, Version: head.Version, Chain: [32]byte(head.Chain),
			MigrationId: merge.migrationId, SourceGenesisSha256: merge.genesis, Auth: world.auth.Tip().Pin(),
		})
		if err != nil {
			t.Fatal(err)
		}
		streams := world.streams.For(device.sidecarId).(sidecar.RecordMergeStreams)
		if err := streams.VouchMerged(t.Context(), world.vaultId, merge.driver.sidecarId, merge.migrationId, moved); err != nil {
			t.Fatal(err)
		}
	}
	held.sync(t, world)
	if reasons := held.reasons(); len(reasons) != 0 {
		t.Errorf("a reader that holds the merge alarms %v", reasons)
	}
	restarted, texts, complete := holds(held.store)
	if !slices.Equal(texts, []string{"kept"}) || !complete || len(restarted.reasons()) != 0 {
		t.Errorf("after a restart the merge reads %v, whole %t, alarms %v", texts, complete, restarted.reasons())
	}
	refused := func(when string) {
		t.Helper()
		later, texts, complete := holds(nil)
		if len(texts) != 0 || complete || !slices.Equal(later.reasons(), []sidecar.SidecarRecordAlarm{sidecar.SidecarRecordAlarmBadEntry}) {
			t.Errorf("%s a new device reads %v, whole %t, alarms %v", when, texts, complete, later.reasons())
		}
	}
	refused("with nobody who stands for the merge")
	vouch(tablet)
	refused("with the word of a device that administers nothing")
	vouch(laptop)
	later, texts, complete := holds(nil)
	if !slices.Equal(texts, []string{"kept"}) || !complete || len(later.reasons()) != 0 {
		t.Errorf("once another repo admin vouched the merge reads %v, whole %t, alarms %v", texts, complete, later.reasons())
	}
}

// D-EVS-82's boundary for a merged vault (RECORD.md section 4.1): an entry whose writer has no right in the
// destination, its push's pin a position of the source's log past any the destination's has, reads in the destination
// with its source's log_id, its signature and chain checked and no pin judged, and only once the merge's EvsMoved has
// closed its stream: killed before the close, the stream stands open and a reader shows none of it and raises
// nothing; the rerun closes it, depositing nothing again.
func TestRecordMergedEntryReadsWithSourceLogIdAtNoPin(t *testing.T) {
	merge := newTestRecordMerge(t)
	source := merge.source
	for range 10 {
		source.publish()
	}
	writer := source.device(true)
	merge.know(writer)
	record := writer.open()
	testRecordAppend(t, record, testRecordNote(nil, "judged in the source"))
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	sourceVersion := source.auth.Tip().Pin().GetVersion()
	if destinationVersion := merge.destination.auth.Tip().Pin().GetVersion(); sourceVersion <= destinationVersion {
		t.Fatalf("the source's log at %d, the destination's at %d", sourceVersion, destinationVersion)
	}

	tap := newTestRecordMergeTap(merge.destination.streams.For(merge.driver.sidecarId))
	tap.failClose = 1
	if _, err := merge.run(tap); !errors.Is(err, errTestRecordMergeKilled) {
		t.Fatalf("the merge killed before its close: %v", err)
	}
	if head := merge.head(); head == nil || head.Moved != nil || head.Version == 0 {
		t.Fatalf("the merge stream before its close: %+v", head)
	}
	reader := merge.destination.newReader(nil, nil)
	if merged := testRecordMerged(reader.sync(t, merge.destination), source.vaultId); len(merged) != 0 {
		t.Fatalf("an open merge stream read %d entries", len(merged))
	}
	if reasons := reader.reasons(); len(reasons) != 0 {
		t.Fatalf("an open merge stream alarmed %v", reasons)
	}

	result, err := merge.run(nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.Deposited != 0 || result.Filed != 0 || result.Version == 0 {
		t.Fatalf("the rerun did %+v", result)
	}
	merged := testRecordMerged(reader.sync(t, merge.destination), source.vaultId)
	if len(merged) != 1 {
		t.Fatalf("the closed merge stream read %d entries", len(merged))
	}
	entry := merged[0]
	if entry.LogId != merge.destination.vaultId || entry.State != sidecar.RecordEntryLive || testRecordMergeText(t, entry) != "judged in the source" {
		t.Fatalf("the merged entry reads %s in %s", entry.State, entry.LogId)
	}
	if logId, other := entry.SourceLogId(); !other || logId != source.vaultId {
		t.Fatalf("the merged entry's log_id names %s", logId)
	}
	if entry.Header.Header.GetPolicyVersion() <= merge.destination.auth.Tip().Pin().GetVersion() {
		t.Fatalf("the entry's policy_version %d is a position the destination reached", entry.Header.Header.GetPolicyVersion())
	}
	if reasons := reader.reasons(); len(reasons) != 0 {
		t.Fatalf("the merged entry alarmed %v", reasons)
	}
	if reasons := merge.reasons(); len(reasons) != 0 {
		t.Fatalf("the merge alarmed %v", reasons)
	}
}

// A verified close is insufficient to publish a history that does not reach that close.
func TestRecordMergedReaderRequiresClosedHistory(t *testing.T) {
	merge := newTestRecordMerge(t)
	first, second := merge.source.device(true), merge.source.device(true)
	if first.sidecarId.Cmp(second.sidecarId) < 0 {
		first, second = second, first
	}
	merge.know(first, second)
	// The authors are in reverse stream order, so the merge keeps their time order in two pushes.
	for _, writer := range []*testRecordDevice{first, second} {
		record := writer.open()
		testRecordAppend(t, record, testRecordNote(nil, "one entry per push"))
		if err := record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		merge.advance(time.Second)
	}
	if result, err := merge.run(nil); err != nil || result.Version != 2 {
		t.Fatalf("the two-push merge returned %+v, %v", result, err)
	}
	for _, test := range []struct {
		name string
		read func([]*sidecar.RecordStreamVersion) []*sidecar.RecordStreamVersion
	}{
		{name: "missing final version", read: func(versions []*sidecar.RecordStreamVersion) []*sidecar.RecordStreamVersion {
			sidecar.CloseRecordStreamVersions(versions[1:])
			return versions[:1]
		}},
		{name: "missing final chain", read: func(versions []*sidecar.RecordStreamVersion) []*sidecar.RecordStreamVersion {
			versions[1].Chain = nil
			return versions
		}},
		{name: "different final chain", read: func(versions []*sidecar.RecordStreamVersion) []*sidecar.RecordStreamVersion {
			versions[1].Chain[0] ^= 1
			return versions
		}},
	} {
		func(t *testing.T) {
			t.Logf("case %v", test.name)
			tap := newTestRecordMergeTap(merge.destination.streams.For(merge.destination.readerId))
			tap.readMerged = test.read
			reader := merge.destination.newReader(nil, tap)
			if entries := reader.sync(t, merge.destination); len(entries) != 0 {
				t.Fatalf("the reader exposed %d entries from the incomplete merge", len(entries))
			}
			if _, complete := reader.reader.Streams(merge.destination.vaultId); complete {
				t.Fatal("the reader reported an incomplete merge as complete")
			}
			if reasons := reader.reasons(); !slices.Equal(reasons, []sidecar.SidecarRecordAlarm{sidecar.SidecarRecordAlarmBadEntry}) {
				t.Fatalf("the reader reported %v", reasons)
			}
			tap.readMerged = nil
			if entries := reader.sync(t, merge.destination); len(entries) != 2 {
				t.Fatalf("the complete merge returned %d entries", len(entries))
			}
		}(t)
	}
	merge.genesis = bytes.Repeat([]byte{0x53}, 32)
	if _, err := merge.run(nil); !errors.Is(err, sidecar.ErrRecordEntryRefused) {
		t.Fatalf("the earlier closure was accepted for another source store: %v", err)
	}
}

// A source log_id is taken for merged entries alone (D-RECORD-16): on the merge ref, an entry naming a third vault,
// neither the merge's source nor the destination, is refused by the merge's ingest with bad_entry, consumed and never
// filed; an entry naming the source vault, pushed to its writer's own stream of the destination, is refused by a
// reader with bad_entry; and deposited there, an ingester consumes it unrecorded with the same alarm.
func TestRecordSourceLogIdOutsideAMergeStreamRefused(t *testing.T) {
	merge := newTestRecordMerge(t)
	source, destination := merge.source, merge.destination

	merge.depositForeign()
	if result, err := merge.run(nil); err == nil || errors.Is(err, sidecar.ErrStorageMergeRefused) {
		t.Fatalf("the merge over a third vault's entry did %+v, %v", result, err)
	}
	if reasons := merge.reasons(); !slices.Equal(reasons, []sidecar.SidecarRecordAlarm{sidecar.SidecarRecordAlarmBadEntry}) {
		t.Fatalf("a third vault's entry raised %v", reasons)
	}
	if standing := merge.standing(); standing != 0 || merge.head() != nil {
		t.Fatalf("%d merge deposits stand, the stream at %+v", standing, merge.head())
	}

	writer := source.device(true)
	merge.know(writer)
	repo := destination.fixture.Repos[destination.vaultId]
	repo.Writers = append(repo.Writers, writer.sidecarId)
	repo.Consented = append(repo.Consented, writer.sidecarId)
	repo.Depositors = append(repo.Depositors, writer.sidecarId)
	destination.publish()
	if err := destination.streams.Grant(destination.vaultId, writer.sidecarId, sidecartest.RecordStreamsScope{Read: true, Write: true, Deposit: true}); err != nil {
		t.Fatal(err)
	}
	hand := writer.handChain()
	testRecordPushTo(t, destination, writer, []uint64{1}, []*sidecar.RecordSealedEntry{hand.seal("pushed where it is no merge")})
	reader := destination.newReader(nil, nil)
	if entries := reader.sync(t, destination); len(entries) != 0 {
		t.Fatalf("a source log_id in a stream read %d entries", len(entries))
	}
	if reasons := reader.reasons(); !slices.Equal(reasons, []sidecar.SidecarRecordAlarm{sidecar.SidecarRecordAlarmBadEntry}) {
		t.Fatalf("a source log_id in a stream raised %v", reasons)
	}

	destination.depositHand(writer, []*sidecar.RecordSealedEntry{hand.seal("deposited where it is no merge")})
	ingester := merge.driver
	testRecordIngest(t, ingester.open(), destination)
	if deposits := destination.waitingDeposits(ingester, writer.sidecarId); len(deposits) != 0 {
		t.Fatalf("%d deposits left", len(deposits))
	}
	if stored := destination.storedEntries(ingester.sidecarId); len(stored) != 0 {
		t.Fatalf("an ingester wrote %d entries of another vault", len(stored))
	}
	if reasons := ingester.alarmReasons(); !slices.Contains(reasons, sidecar.SidecarRecordAlarmBadEntry) {
		t.Fatalf("a deposited source log_id raised %v", reasons)
	}
}

// §11.12's vault row: an entry the source erased goes as its header alone, no key to deposit, so the destination reads
// it erased, its chain whole and its neighbours live; a merged erasure entry erases only entries of its own log, so
// one naming an entry the destination's own writer wrote leaves that entry live.
func TestRecordMergeKeepsErasedEntriesErased(t *testing.T) {
	ctx := t.Context()
	merge := newTestRecordMerge(t)
	source := merge.source
	eraser, _ := source.eraserDevice()
	admin, _ := source.eraserDevice()
	depositing, _ := source.eraserDevice()
	writer := source.device(true)
	// an owner's consented device deposits as it writes (§8.8's vault row)
	sourceVault := source.fixture.Repos[source.vaultId]
	sourceVault.Depositors = append(sourceVault.Depositors, depositing.sidecarId)
	source.publish()
	merge.know(eraser, admin, depositing, writer)
	own := merge.destination.device(true)
	ownRecord := own.open()
	ownRef := testRecordAppend(t, ownRecord, testRecordNote(nil, "own"))
	if err := ownRecord.Flush(ctx); err != nil {
		t.Fatal(err)
	}

	eraserRecord := eraser.open()
	kept := testRecordAppend(t, eraserRecord, testRecordNote(nil, "kept"))
	erased := testRecordAppend(t, eraserRecord, testRecordNote(nil, "erased"))
	after := testRecordAppend(t, eraserRecord, testRecordNote(nil, "after"))
	if err := eraserRecord.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	merge.advance(time.Second)
	erasure, err := eraserRecord.Eraser().Erase(ctx, &sidecar.RecordEraseArgs{
		LogId: source.vaultId, EntryIds: []sidecar.Id{erased.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
	})
	if err != nil || len(erasure.Erased) != 1 {
		t.Fatalf("the source's erasure: %+v, %v", erasure, err)
	}
	if err := eraserRecord.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	merge.advance(time.Second)
	// an erasure entry naming the destination's own entry, which the source holds no entry of
	admin.pushHand([]uint64{1}, []*sidecar.RecordSealedEntry{admin.handChain().sealErasure(ownRef.EntryId)}, nil)
	// two that name nothing in the source and none in the destination either: a device's that may not erase, by its own
	// push, and an admin's that came by deposit
	writer.pushHand([]uint64{1}, []*sidecar.RecordSealedEntry{writer.handChain().sealErasure(kept.EntryId)}, nil)
	source.depositHand(depositing, []*sidecar.RecordSealedEntry{depositing.handChain().sealErasure(after.EntryId)})
	sourceEntries := source.newReader(nil, nil).sync(t, source)
	if len(sourceEntries) != 6 {
		t.Fatalf("the source holds %d entries", len(sourceEntries))
	}

	result, err := merge.run(nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.Deposited != 7 || result.HeaderOnly != 3 || result.Filed != 7 || result.Refused != 0 {
		t.Fatalf("the merge did %+v", result)
	}
	reader := merge.destination.newReader(nil, nil)
	entries := reader.sync(t, merge.destination)
	merged := map[sidecar.Id]*sidecar.RecordReadEntry{}
	for _, entry := range testRecordMerged(entries, source.vaultId) {
		merged[entry.EntryId] = entry
	}
	if len(merged) != 7 {
		t.Fatalf("the destination holds %d merged entries", len(merged))
	}
	if entry := merged[erased.EntryId]; entry == nil || entry.State != sidecar.RecordEntryErased || entry.Body != nil || !reader.reader.Erased(merge.destination.vaultId, erased.EntryId) {
		t.Fatalf("the erased entry merged as %+v", entry)
	}
	for _, ref := range []*sidecar.RecordEntryRef{kept, after} {
		if entry := merged[ref.EntryId]; entry == nil || entry.State != sidecar.RecordEntryLive || entry.Body == nil {
			t.Fatalf("an entry beside the erased one merged as %+v", entry)
		}
	}
	ownEntry, ok := reader.reader.Entry(merge.destination.vaultId, ownRef.EntryId)
	if !ok || ownEntry.State != sidecar.RecordEntryLive || testRecordMergeText(t, ownEntry) != "own" {
		t.Fatal("a merged erasure entry erased the destination's own entry")
	}
	if reasons := reader.reasons(); len(reasons) != 0 {
		t.Fatalf("the destination's reader alarmed %v", reasons)
	}
}

// RECORD.md section 4.1's R log, kept beside or skipped, never merged: the vault's merge refuses any kind but a vault
// before it binds either store, as ErrStorageMergeRefused, which reopens the clash without merge, and an engine's
// registry holding it offers a merge for the vault alone.
func TestRecordMergeRefusesAnRLog(t *testing.T) {
	bound := 0
	merge := sidecar.NewRecordVaultMerge(&sidecar.RecordVaultMergeSeam{
		SidecarId: sidecar.NewId(),
		Bind: func(ctx context.Context, args *sidecar.StorageMergeArgs) (*sidecar.RecordVaultMergeBinding, error) {
			bound += 1
			return nil, errors.New("no binding here")
		},
	})
	kinds := []protocol.RepoKind{
		protocol.RepoKind_REPO_KIND_RECORD, protocol.RepoKind_REPO_KIND_AGENTS, protocol.RepoKind_REPO_KIND_GENERAL,
	}
	for _, kind := range kinds {
		result, err := merge(t.Context(), &sidecar.StorageMergeArgs{MigrationId: sidecar.NewId(), Kind: kind})
		if result != nil || !errors.Is(err, sidecar.ErrStorageMergeRefused) {
			t.Errorf("a %s merge: %+v, %v", kind, result, err)
		}
	}
	if bound != 0 {
		t.Errorf("a merge of another kind bound its stores %d times", bound)
	}
	registry := sidecar.NewStorageMergeRegistry()
	registry.Register(protocol.RepoKind_REPO_KIND_VAULT, merge)
	if registry.Lookup(protocol.RepoKind_REPO_KIND_RECORD) != nil || registry.Lookup(protocol.RepoKind_REPO_KIND_VAULT) == nil {
		t.Fatal("the registry offers a merge for an R log, or none for the vault")
	}
}

// evs as a device whose store another device holds reaches it: while away, every call answers EVS_HOLDER_OFFLINE
// (§11.11) having sent nothing, as storage_current_remote.go's dial does.
type testRecordHolderAway struct {
	sidecar.RecordStreams
	holderId sidecar.Id

	stateLock sync.Mutex
	away      bool
	since     time.Time
}

func (self *testRecordHolderAway) setAway(away bool, now time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.away = away
	self.since = now
}

// The holder's absence, nil while it answers.
func (self *testRecordHolderAway) offline() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.away {
		return nil
	}
	return &sidecar.EvsHolderOfflineError{HolderId: self.holderId, Holder: "Pixel", Since: self.since, Err: sidecar.ErrStorageHolderOffline}
}

func (self *testRecordHolderAway) Append(ctx context.Context, repoId sidecar.Id, push *sidecar.RecordStreamPush) (*sidecar.RecordStreamCommit, error) {
	if err := self.offline(); err != nil {
		return nil, err
	}
	return self.RecordStreams.Append(ctx, repoId, push)
}

func (self *testRecordHolderAway) Deposit(ctx context.Context, repoId sidecar.Id, deposit *sidecar.RecordStreamDeposit) (*sidecar.RecordStreamCommit, error) {
	if err := self.offline(); err != nil {
		return nil, err
	}
	return self.RecordStreams.Deposit(ctx, repoId, deposit)
}

func (self *testRecordHolderAway) Streams(ctx context.Context, repoId sidecar.Id) ([]*sidecar.RecordStreamHead, error) {
	if err := self.offline(); err != nil {
		return nil, err
	}
	return self.RecordStreams.Streams(ctx, repoId)
}

func (self *testRecordHolderAway) ReadStream(ctx context.Context, repoId sidecar.Id, writerSidecarId sidecar.Id, afterVersion uint64) ([]*sidecar.RecordStreamVersion, error) {
	if err := self.offline(); err != nil {
		return nil, err
	}
	return self.RecordStreams.ReadStream(ctx, repoId, writerSidecarId, afterVersion)
}

func (self *testRecordHolderAway) ReadSlot(ctx context.Context, repoId sidecar.Id, slotId sidecar.Id) (*sidecar.RecordSlot, error) {
	if err := self.offline(); err != nil {
		return nil, err
	}
	return self.RecordStreams.ReadSlot(ctx, repoId, slotId)
}

func (self *testRecordHolderAway) ReadBody(ctx context.Context, repoId sidecar.Id, writerSidecarId sidecar.Id, version uint64, path string) (*sidecar.Blob, error) {
	if err := self.offline(); err != nil {
		return nil, err
	}
	return self.RecordStreams.ReadBody(ctx, repoId, writerSidecarId, version, path)
}

func (self *testRecordHolderAway) DepositRefs(ctx context.Context, repoId sidecar.Id) ([]*sidecar.RecordStreamHead, error) {
	if err := self.offline(); err != nil {
		return nil, err
	}
	return self.RecordStreams.DepositRefs(ctx, repoId)
}

func (self *testRecordHolderAway) ReadDeposits(ctx context.Context, repoId sidecar.Id, depositorSidecarId sidecar.Id, opens func(deposit *sidecar.RecordStreamDepositVersion) bool, visit func(deposit *sidecar.RecordStreamDepositVersion) error) error {
	if err := self.offline(); err != nil {
		return err
	}
	return self.RecordStreams.ReadDeposits(ctx, repoId, depositorSidecarId, opens, visit)
}

func (self *testRecordHolderAway) Consume(ctx context.Context, repoId sidecar.Id, consume *sidecar.RecordStreamConsume) (*sidecar.RecordStreamCommit, error) {
	if err := self.offline(); err != nil {
		return nil, err
	}
	return self.RecordStreams.Consume(ctx, repoId, consume)
}

func (self *testRecordHolderAway) Erase(ctx context.Context, repoId sidecar.Id, erase *sidecar.RecordStreamErase) (*sidecar.RecordStreamCommit, error) {
	if err := self.offline(); err != nil {
		return nil, err
	}
	return self.RecordStreams.Erase(ctx, repoId, erase)
}

func (self *testRecordHolderAway) ReadErasures(ctx context.Context, repoId sidecar.Id, afterVersion uint64) ([]*sidecar.RecordStreamErasure, error) {
	if err := self.offline(); err != nil {
		return nil, err
	}
	return self.RecordStreams.ReadErasures(ctx, repoId, afterVersion)
}

// D-RECORD-16's writer away from its holder (section 4.1; §11.11's EVS_HOLDER_OFFLINE): Append seals and journals as
// always, each entry its next seq, a draft after a failed push among them; every try of the push meets the holder away
// and goes again as the same plan, one push id and slot, across a restart too, so it is neither delivered nor failed,
// no seq is burned and no alarm raised; once the holder answers the stream takes every entry in seq order, which a
// reader verifies whole.
func TestRecordWriterAwayFromHolderKeepsOrder(t *testing.T) {
	ctx := t.Context()
	world := newTestRecordWorld(t)
	device := world.device(true)
	away := &testRecordHolderAway{RecordStreams: device.tap.RecordStreams, holderId: sidecar.NewId()}
	device.tap.RecordStreams = away
	record := device.open()
	testRecordAppend(t, record, testRecordNote(nil, "before"))
	if err := record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	sent := device.tap.pushCount()

	away.setAway(true, world.clock.Now())
	texts := []string{"before"}
	for index := range 3 {
		text := fmt.Sprintf("away %d", index+1)
		ref := testRecordAppend(t, record, testRecordNote(nil, text))
		if ref.Spooled || ref.LogId != world.vaultId || ref.Seq != uint64(index+2) {
			t.Fatalf("%s while the holder is away: %+v", text, ref)
		}
		texts = append(texts, text)
		world.clock.Advance(time.Second)
	}
	for range 2 {
		if err := record.Flush(ctx); !errors.Is(err, sidecar.ErrEvsHolderOffline) {
			t.Fatalf("a flush while the holder is away: %v", err)
		}
	}
	ref := testRecordAppend(t, record, testRecordNote(nil, "away 4"))
	if ref.Spooled || ref.Seq != 5 {
		t.Fatalf("a draft after the pushes met the holder away: %+v", ref)
	}
	texts = append(texts, "away 4")
	if err := record.Flush(ctx); !errors.Is(err, sidecar.ErrEvsHolderOffline) {
		t.Fatalf("a flush while the holder is away: %v", err)
	}
	if stored := world.storedEntries(device.sidecarId); len(stored) != 1 {
		t.Fatalf("%d entries reached the holder while it was away", len(stored))
	}

	// a restart while the holder is away: the plan stands in the journal
	restarted := device.cold()
	if err := restarted.Flush(ctx); err == nil {
		t.Fatal("a flush while the holder is away reported every entry sent")
	}
	away.setAway(false, time.Time{})
	if err := restarted.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if err := restarted.Flush(ctx); err != nil {
		t.Fatal(err)
	}

	device.tap.stateLock.Lock()
	tries := slices.Clone(device.tap.pushes[sent:])
	device.tap.stateLock.Unlock()
	plan := tries[0]
	committed := 0
	for _, try := range tries {
		if try.PushId != plan.PushId {
			break
		}
		committed += 1
		if try.SlotId != plan.SlotId || len(try.Entries) != len(plan.Entries) {
			t.Fatalf("a try of the plan changed its slot or entries")
		}
	}
	// three tries while the holder was away, the restart's flush reaching no stream to reconcile, then its commit
	if committed != 4 || len(tries) != 5 || len(plan.Entries) != 3 {
		t.Fatalf("the plan went %d times as one push, with %d entries, of %d tries", committed, len(plan.Entries), len(tries))
	}

	stored := world.storedEntries(device.sidecarId)
	if got := testRecordTexts(t, stored); !slices.Equal(got, texts) {
		t.Fatalf("the stream holds %v", got)
	}
	for index, item := range stored {
		if item.header.GetSeq() != uint64(index+1) || item.path != fmt.Sprintf("e/0/0/%d", index+1) {
			t.Errorf("entry %d is seq %d at %s", index, item.header.GetSeq(), item.path)
		}
	}
	reader := world.newReader(nil, nil)
	if entries := reader.sync(t, world); len(entries) != len(texts) {
		t.Fatalf("a reader holds %d entries", len(entries))
	}
	if reasons := reader.reasons(); len(reasons) != 0 {
		t.Fatalf("a reader alarmed %v", reasons)
	}
	if reasons := device.alarmReasons(); len(reasons) != 0 {
		t.Fatalf("the writer alarmed %v while its holder was away", reasons)
	}
}
