//go:build !sidecar_http

// What a start shows of a vault whose entries were written before the config log's newest base (record_unchecked.go),
// over a real config log (record_auth_network_test.go). External, as record_writer_test.go.

package sidecar_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A vault of one member's: laptop and phone write their own streams, helper is a device nobody consented, whose
// entries one of them takes in, and fresh is the device that starts later.
type testRecordPastWorld struct {
	*testRecordWorld
	network                      *sidecar.RecordAuthTestNetwork
	laptop, phone, helper, fresh *testRecordDevice
}

func newTestRecordPastWorld(t *testing.T) *testRecordPastWorld {
	t.Helper()
	world := newTestRecordWorld(t)
	network := sidecar.NewRecordAuthTestNetwork(t)
	past := &testRecordPastWorld{
		testRecordWorld: world, network: network,
		laptop: world.device(true), phone: world.device(true), helper: world.device(false), fresh: world.device(true),
	}
	for _, device := range []*testRecordDevice{past.laptop, past.phone, past.helper, past.fresh} {
		device.auth = network.Running
	}
	network.AdmitMember(world.memberId, past.laptop.sidecarId, past.laptop.key)
	network.AdmitDevice(&past.laptop.sidecarId, world.memberId, past.phone.sidecarId, past.phone.key)
	network.AdmitDevice(nil, world.memberId, past.helper.sidecarId, past.helper.key)
	network.AdmitDevice(&past.laptop.sidecarId, world.memberId, past.fresh.sidecarId, past.fresh.key)
	network.CreateVault(past.laptop.sidecarId, world.vaultId)
	return past
}

// Appends count notes named text by device and sends them.
func (self *testRecordPastWorld) write(device *testRecordDevice, count int, text string) {
	self.t.Helper()
	record := device.open()
	for index := range count {
		testRecordAppend(self.t, record, testRecordNote(nil, fmt.Sprintf("%s %d", text, index+1)))
	}
	if err := record.Flush(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
}

// Takes in the waiting deposits as device.
func (self *testRecordPastWorld) takeIn(device *testRecordDevice) {
	self.t.Helper()
	self.takeInFrom(device, self.helper)
}

func (self *testRecordPastWorld) takeInFrom(device *testRecordDevice, depositor *testRecordDevice) {
	self.t.Helper()
	record := device.open()
	for range 2 {
		testRecordIngest(self.t, record, self.testRecordWorld)
		if err := record.Flush(self.t.Context()); err != nil {
			self.t.Fatal(err)
		}
	}
	if waiting := self.waitingDeposits(device, depositor.sidecarId); len(waiting) != 0 {
		self.t.Fatalf("%d deposits still wait", len(waiting))
	}
}

// Starts device as a new process over the config log's newest base, and answers its synced reader.
func (self *testRecordPastWorld) start(device *testRecordDevice) *sidecar.RecordReader {
	self.t.Helper()
	device.auth = self.network.Started
	reader := device.cold().Reader()
	if err := reader.Sync(self.t.Context(), self.vaultId); err != nil {
		self.t.Fatal(err)
	}
	return reader
}

// The entries' note texts, in order, an entry of another kind by its kind.
func testRecordReadTexts(t *testing.T, entries []*sidecar.RecordReadEntry) []string {
	t.Helper()
	texts := []string{}
	for _, entry := range entries {
		if kind := entry.Header.Kind(); kind != sidecar.RecordKindNote {
			texts = append(texts, kind.String())
			continue
		}
		body := &protocol.CoordinationBody{}
		if err := proto.Unmarshal(entry.Body, body); err != nil {
			t.Fatal(err)
		}
		texts = append(texts, body.GetText())
	}
	return texts
}

// The texts named by the right their entries have.
func testRecordRightTexts(right sidecar.RecordEntryRight, texts ...string) []string {
	named := []string{}
	for _, text := range texts {
		named = append(named, right.String()+" "+text)
	}
	return named
}

// Fails unless the reader's entries are judged, and those apart apart, each named by its right, both in any order, and
// unless it counts what it leaves out by its writer.
func (self *testRecordPastWorld) check(label string, reader *sidecar.RecordReader, judged []string, apart []string, counts ...*sidecar.RecordUnshownCount) {
	self.t.Helper()
	entries := reader.Entries(self.vaultId)
	sorted := func(texts []string) []string { return slices.Sorted(slices.Values(texts)) }
	if got := testRecordReadTexts(self.t, entries); !slices.Equal(sorted(got), sorted(judged)) {
		self.t.Errorf("%s: its entries are %q, not %q", label, got, judged)
	}
	if slices.ContainsFunc(entries, func(entry *sidecar.RecordReadEntry) bool { return entry.Right != sidecar.RecordEntryRightJudged }) {
		self.t.Errorf("%s: an entry not judged among the log's", label)
	}
	gotApart := []string{}
	for _, entry := range reader.EntriesApart(self.vaultId) {
		gotApart = append(gotApart, testRecordRightTexts(entry.Right, testRecordReadTexts(self.t, []*sidecar.RecordReadEntry{entry})...)...)
		_, held := reader.Entry(self.vaultId, entry.EntryId)
		_, heldLeaf := reader.EntryOfLeaf(self.vaultId, entry.Leaf)
		if entry.Right == sidecar.RecordEntryRightJudged || held || heldLeaf {
			self.t.Errorf("%s: an entry apart reads as one of the log's", label)
		}
	}
	if !slices.Equal(sorted(gotApart), sorted(apart)) {
		self.t.Errorf("%s: holds %q apart, not %q", label, gotApart, apart)
	}
	got := reader.UnshownCounts(self.vaultId)
	if !slices.EqualFunc(got, counts, func(a *sidecar.RecordUnshownCount, b *sidecar.RecordUnshownCount) bool { return *a == *b }) {
		self.t.Errorf("%s: %d counts of what is not shown, not the %d expected", label, len(got), len(counts))
		for _, count := range got {
			self.t.Errorf("    %+v", *count)
		}
	}
}

// Every entry of the vault was written before the newest base, so the new device has no state for any of them: before
// the rows were asked it showed none, with no error. It shows what a standing device wrote and took in, and keeps the
// replaced phone's apart, counted.
func TestRecordReaderShowsAVaultWrittenBeforeTheNewestBase(t *testing.T) {
	world := newTestRecordPastWorld(t)
	world.write(world.laptop, 2, "laptop")
	world.write(world.phone, 3, "phone")
	world.write(world.helper, 2, "helper")
	world.takeIn(world.laptop)
	world.network.Revoke(world.laptop.sidecarId, world.phone.sidecarId, 0)
	unshown := &sidecar.RecordUnshownCount{SidecarId: world.phone.sidecarId, UncheckedCount: 3}
	judged, phones := []string{"laptop 1", "laptop 2", "helper 1", "helper 2"}, []string{"phone 1", "phone 2", "phone 3"}
	apart := testRecordRightTexts(sidecar.RecordEntryRightUnchecked, phones...)
	for _, save := range []func() uint64{world.network.SaveConfig, world.network.FoldConfig} {
		save()
		world.fresh.wipe()
		world.check("a new device", world.start(world.fresh), judged, apart, unshown)
		// what it read is no reason to trust it
		world.check("the new device, started again", world.start(world.fresh), judged, apart, unshown)
	}
	if reasons := world.fresh.alarmReasons(); len(reasons) != 0 {
		t.Errorf("the new device raised %v", reasons)
	}
	// the laptop judged the phone's entries while it held the states, and pinned them
	world.check("the laptop, running", world.synced(world.laptop), slices.Concat(judged, phones), nil)
	world.check("the laptop, started again", world.start(world.laptop), slices.Concat(judged, phones), nil)
	// without its pins it knows no more than a new device
	world.laptop.wipe()
	world.check("the laptop without its pins", world.start(world.laptop), judged, apart, unshown)
}

// An unchecked entry stays so over a restart, which reads this device's own pins: they hold what it judged, never what
// it read. A judged entry of the same writer above it takes the mark off, over a restart too, and does not judge it.
func TestRecordReaderVouchesForWhatLiesBelowAJudgedEntry(t *testing.T) {
	world := newTestRecordPastWorld(t)
	world.write(world.laptop, 1, "laptop")
	world.write(world.helper, 2, "by the phone")
	world.takeIn(world.phone)
	world.network.Revoke(world.laptop.sidecarId, world.phone.sidecarId, 0)
	world.write(world.helper, 1, "by the laptop")
	world.network.Revoke(world.laptop.sidecarId, world.helper.sidecarId, 0)
	// one base: a device that starts keeps no state before it, and the running laptop still judges the waiting deposit
	world.network.SaveConfig()
	texts := []string{"by the phone 1", "by the phone 2"}
	unchecked := testRecordRightTexts(sidecar.RecordEntryRightUnchecked, texts...)
	uncheckedCount := &sidecar.RecordUnshownCount{SidecarId: world.helper.sidecarId, UncheckedCount: 2}
	reader := world.start(world.fresh)
	world.check("first read", reader, []string{"laptop 1"}, unchecked, uncheckedCount)
	world.check("after a restart", world.start(world.fresh), []string{"laptop 1"}, unchecked, uncheckedCount)

	world.takeIn(world.laptop)
	vouched := testRecordRightTexts(sidecar.RecordEntryRightVouched, texts...)
	vouchedCount := &sidecar.RecordUnshownCount{SidecarId: world.helper.sidecarId, VouchedCount: 2}
	if err := reader.Sync(t.Context(), world.vaultId); err != nil {
		t.Fatal(err)
	}
	world.check("a judged entry above them", reader, []string{"laptop 1", "by the laptop 1"}, vouched, vouchedCount)
	world.check("a restart after that", world.start(world.fresh), []string{"laptop 1", "by the laptop 1"}, vouched, vouchedCount)
	if reasons := world.fresh.alarmReasons(); len(reasons) != 0 {
		t.Errorf("the device raised %v", reasons)
	}
}

// What a device judged stays judged once it keeps no state for that either, and so does what a judged entry vouched
// for: both are read from what it keeps, and neither from its having read them.
func TestRecordReaderKeepsWhatItJudgedAboveAnUncheckedEntry(t *testing.T) {
	world := newTestRecordPastWorld(t)
	world.write(world.phone, 2, "old")
	world.network.SaveConfig()
	world.network.SaveConfig()
	world.write(world.phone, 1, "later")
	world.network.Revoke(world.laptop.sidecarId, world.phone.sidecarId, 0)
	vouched := testRecordRightTexts(sidecar.RecordEntryRightVouched, "old 1", "old 2")
	count := &sidecar.RecordUnshownCount{SidecarId: world.phone.sidecarId, VouchedCount: 2}
	world.check("the later one's state kept", world.start(world.fresh), []string{"later 1"}, vouched, count)
	world.network.SaveConfig()
	world.network.SaveConfig()
	world.check("no state kept for any", world.start(world.fresh), []string{"later 1"}, vouched, count)
	world.check("and again", world.start(world.fresh), []string{"later 1"}, vouched, count)
	world.fresh.wipe()
	world.check("a device that never judged one", world.start(world.fresh), []string{},
		testRecordRightTexts(sidecar.RecordEntryRightUnchecked, "old 1", "old 2", "later 1"),
		&sidecar.RecordUnshownCount{SidecarId: world.phone.sidecarId, UncheckedCount: 3})
}

// A vouched entry is shown and allows nothing: a decision signed at a pin whose rights this device cannot ask is no
// decision to a requester, though its writer signed a judged entry over it. The device that judged it has it.
func TestRecordApprovalsTakeNoVouchedDecision(t *testing.T) {
	world := newTestRecordPastWorld(t)
	laptopRecord, phoneRecord := world.laptop.open(), world.phone.open()
	action := testRecordDnsSet(t, "198.51.100.7")
	request := testRecordParsedRequest(t, world.approvalRequest(world.laptop, action.Bytes, "set it", nil))
	if _, err := laptopRecord.Approvals().FileRequest(request); err != nil {
		t.Fatal(err)
	}
	if err := laptopRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := phoneRecord.Approvals().FileDecision(t.Context(), world.vaultId, world.phone.decide(request), nil); err != nil {
		t.Fatal(err)
	}
	if err := phoneRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := laptopRecord.Approvals().Decision(t.Context(), request.ApprovalId()); err != nil {
		t.Fatalf("the device that judged the decision: %v", err)
	}
	world.network.SaveConfig()
	world.network.SaveConfig()
	testRecordAppend(t, phoneRecord, testRecordNote(nil, "later"))
	if err := phoneRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.network.Revoke(world.laptop.sidecarId, world.phone.sidecarId, 0)
	world.fresh.auth = world.network.Started
	freshRecord := world.fresh.open()
	if _, err := freshRecord.Approvals().Decision(t.Context(), request.ApprovalId()); !errors.Is(err, sidecar.ErrRecordApprovalPending) {
		t.Fatalf("a requester got a vouched decision: %v", err)
	}
	world.check("the requester", freshRecord.Reader(), []string{sidecar.RecordKindApproval.String(), "later"},
		testRecordRightTexts(sidecar.RecordEntryRightVouched, sidecar.RecordKindApprovalDecision.String()),
		&sidecar.RecordUnshownCount{SidecarId: world.phone.sidecarId, VouchedCount: 1})
}

// A device that was off at the removal starts to read while evs doesn't answer yet, and hears of the removal and of two
// saved settings after it before evs does. It judges what then comes by what it knows by then, so what the removed phone
// wrote last is unchecked, in the read that waited, in the next, and after a restart. What it read before stays judged.
func TestRecordReaderJudgesWhatComesByWhatItKnowsThen(t *testing.T) {
	world := newTestRecordPastWorld(t)
	world.write(world.phone, 2, "read before")
	reader := world.synced(world.laptop)
	world.write(world.phone, 2, "last")
	heard := false
	world.laptop.tap.setListing(func(repoId sidecar.Id) {
		if repoId != world.vaultId || heard {
			return
		}
		heard = true
		world.network.Revoke(world.laptop.sidecarId, world.phone.sidecarId, 0)
		world.network.SaveConfig()
		world.network.SaveConfig()
	})
	defer world.laptop.tap.setListing(nil)
	judged := []string{"read before 1", "read before 2"}
	apart := testRecordRightTexts(sidecar.RecordEntryRightUnchecked, "last 1", "last 2")
	unshown := &sidecar.RecordUnshownCount{SidecarId: world.phone.sidecarId, UncheckedCount: 2}
	for _, label := range []string{"the read that waited", "the next read"} {
		if err := reader.Sync(t.Context(), world.vaultId); err != nil {
			t.Fatal(err)
		}
		world.check(label, reader, judged, apart, unshown)
	}
	if !heard {
		t.Fatal("no read of the vault asked evs")
	}
	world.check("after a restart", world.start(world.laptop), judged, apart, unshown)
	if reasons := world.laptop.alarmReasons(); len(reasons) != 0 {
		t.Errorf("the device raised %v", reasons)
	}
}

// A compromise revocation reaches a writer's entries from its position on, whatever the rows say of its right, and they
// are refused and counted. What the writer signed before stands as any ended device's.
func TestRecordReaderRefusesPastACompromise(t *testing.T) {
	world := newTestRecordPastWorld(t)
	world.write(world.phone, 1, "before")
	since := world.network.SaveConfig()
	world.write(world.phone, 2, "after")
	world.network.Revoke(world.laptop.sidecarId, world.phone.sidecarId, since)
	world.network.SaveConfig()
	world.network.SaveConfig()
	world.check("a new device", world.start(world.fresh), []string{}, testRecordRightTexts(sidecar.RecordEntryRightUnchecked, "before 1"),
		&sidecar.RecordUnshownCount{SidecarId: world.phone.sidecarId, RefusedCount: 2, UncheckedCount: 1})
	if reasons := world.fresh.alarmReasons(); !slices.Equal(reasons, []sidecar.SidecarRecordAlarm{sidecar.SidecarRecordAlarmBadEntry, sidecar.SidecarRecordAlarmBadEntry}) {
		t.Errorf("the device raised %v", reasons)
	}
}

// Nothing acts on an unchecked entry: an erasure entry among them erases nothing, here or in what this device writes.
func TestRecordReaderErasesNothingForAnUncheckedEntry(t *testing.T) {
	world := newTestRecordPastWorld(t)
	world.write(world.laptop, 2, "laptop")
	entries := world.synced(world.laptop).Entries(world.vaultId)
	record := world.phone.open()
	testRecordAppend(t, record, &sidecar.RecordDraft{
		Kind: sidecar.RecordKindErasure, Source: sidecar.RecordSourceObserved,
		Body: &protocol.ErasureBody{
			ErasureId: entries[0].EntryId.Bytes(), Reason: uint32(sidecar.RecordErasureReasonPerson),
			EntryIds: [][]byte{entries[0].EntryId.Bytes(), entries[1].EntryId.Bytes()},
		},
	})
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.network.Revoke(world.laptop.sidecarId, world.phone.sidecarId, 0)
	world.network.SaveConfig()
	world.network.SaveConfig()
	reader := world.start(world.fresh)
	world.check("a new device", reader, []string{"laptop 1", "laptop 2"},
		testRecordRightTexts(sidecar.RecordEntryRightUnchecked, sidecar.RecordKindErasure.String()),
		&sidecar.RecordUnshownCount{SidecarId: world.phone.sidecarId, UncheckedCount: 1})
	for _, entry := range entries {
		if reader.Erased(world.vaultId, entry.EntryId) {
			t.Error("an entry reads erased by an unchecked erasure")
		}
	}
}

// Only a caller that asks for the rows gets an entry judged by them, and a stream the rows say its writer never had is
// refused: a device nobody consented deposits, and writes no stream of its own.
func TestVerifyRecordEntryAsksTheRowsOnlyWhereItIsTold(t *testing.T) {
	world := newTestRecordPastWorld(t)
	pin := world.network.Running().Pin()
	world.write(world.phone, 1, "phone")
	world.write(world.helper, 1, "helper")
	world.takeIn(world.laptop)
	world.network.SaveConfig()
	world.network.SaveConfig()
	started := world.network.Started()
	verify := func(streamId sidecar.Id, stored *testRecordStored, rows bool) (bool, error) {
		signedBytes, err := proto.Marshal(stored.entry.GetHeader())
		if err != nil {
			t.Fatal(err)
		}
		verified, err := sidecar.VerifyRecordEntry(started, world.vaultId, signedBytes, &sidecar.RecordEntryArrival{
			StreamSidecarId: streamId, PushPin: pin, RowsPastRetention: rows,
		})
		return err == nil && verified.RightUnchecked, err
	}
	byPhone := world.storedEntries(world.phone.sidecarId)[0]
	if _, err := verify(world.phone.sidecarId, byPhone, false); !errors.Is(err, sidecar.ErrRecordEntryRefused) {
		t.Errorf("a pin the state does not keep, with the rows not asked for: %v", err)
	}
	if unchecked, err := verify(world.phone.sidecarId, byPhone, true); err != nil || unchecked {
		t.Errorf("an entry of a device that writes then and now: unchecked %t, %v", unchecked, err)
	}
	taken := world.storedEntries(world.laptop.sidecarId)
	byHelper := taken[len(taken)-1]
	if sidecar.Id(byHelper.header.GetWriterSidecarId()) != world.helper.sidecarId {
		t.Fatal("the laptop's last entry is not the helper's")
	}
	if unchecked, err := verify(world.laptop.sidecarId, byHelper, true); err != nil || unchecked {
		t.Errorf("a deposit the laptop took in: unchecked %t, %v", unchecked, err)
	}
	if _, err := verify(world.helper.sidecarId, byHelper, true); !errors.Is(err, sidecar.ErrRecordEntryRefused) {
		t.Errorf("a stream of its own for a device nobody consented: %v", err)
	}
}

// A merged entry reads as judged in its source's log, so a vault that holds an unchecked one is not merged: the merge
// refuses, naming its writer, with nothing written.
func TestRecordVaultMergeRefusesAnUncheckedEntry(t *testing.T) {
	merge := newTestRecordMerge(t)
	network := sidecar.NewRecordAuthTestNetwork(t)
	phone := merge.source.device(true)
	phone.auth = network.Running
	network.AdmitMember(merge.source.memberId, merge.driver.sidecarId, merge.driver.key)
	network.AdmitDevice(&merge.driver.sidecarId, merge.source.memberId, phone.sidecarId, phone.key)
	network.CreateVault(merge.driver.sidecarId, merge.source.vaultId)
	merge.know(phone)
	merge.sourceAuth = network.Started
	record := phone.open()
	testRecordAppend(t, record, testRecordNote(nil, "the phone's"))
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	network.Revoke(merge.driver.sidecarId, phone.sidecarId, 0)
	network.SaveConfig()
	network.SaveConfig()
	_, err := merge.run(nil)
	if !errors.Is(err, sidecar.ErrStorageMergeRefused) || !strings.Contains(err.Error(), phone.sidecarId.String()) {
		t.Fatalf("the merge of an unchecked entry: %v", err)
	}
	if merge.standing() != 0 || merge.head() != nil {
		t.Fatal("the merge wrote before it refused")
	}
}

// A device with nothing of the record kept, as after a new install.
func (self *testRecordDevice) wipe() {
	self.t.Helper()
	store, err := sidecartest.NewFakeStore().Root().Directory("record", "record")
	if err != nil {
		self.t.Fatal(err)
	}
	self.store = store
}

// A reader of device's own record, synced with the rights it judges by now.
func (self *testRecordPastWorld) synced(device *testRecordDevice) *sidecar.RecordReader {
	self.t.Helper()
	reader := device.cold().Reader()
	if err := reader.Sync(self.t.Context(), self.vaultId); err != nil {
		self.t.Fatal(err)
	}
	return reader
}
