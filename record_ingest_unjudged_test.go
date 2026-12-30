//go:build !sidecar_http

// record_ingest.go's right step where this device holds no state to judge a deposit at (RECORD.md section 5.4's step
// 3): only a judgement consumes. A deposit no state here judges stands, unopened, with deposit_unjudged once, the ones
// after it go on and its depositor's mark stays below it; one a state judges and refuses goes with bad_entry as
// before. External, as record_writer_test.go.

package sidecar_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A device's view of the world's rights whose answers about the past fail as a test sets them.
type testRecordPastAuth struct {
	sidecar.RecordAuthView

	// At's answer for a pin below before
	before uint64
	atErr  error
	// RightEnded's
	endedErr error
}

func (self *testRecordPastAuth) At(pin *bridge.AuthPin) (sidecar.RecordAuthView, error) {
	if self.atErr != nil && pin.GetVersion() < self.before {
		return nil, self.atErr
	}
	return self.RecordAuthView.At(pin)
}

func (self *testRecordPastAuth) RightEnded(repoId sidecar.Id, sidecarId sidecar.Id, after uint64) (int64, bool, error) {
	if self.endedErr != nil && after < self.before {
		return 0, false, self.endedErr
	}
	return self.RecordAuthView.RightEnded(repoId, sidecarId, after)
}

// Counts the deposits a device opened, by id.
type testRecordOpenedDeposits struct {
	sidecar.RecordStreams

	counts map[sidecar.Id]int
}

func (self *testRecordOpenedDeposits) ReadDeposits(ctx context.Context, repoId sidecar.Id, depositorSidecarId sidecar.Id, opens func(deposit *sidecar.RecordStreamDepositVersion) bool, visit func(deposit *sidecar.RecordStreamDepositVersion) error) error {
	return self.RecordStreams.ReadDeposits(ctx, repoId, depositorSidecarId, opens, func(deposit *sidecar.RecordStreamDepositVersion) error {
		self.counts[deposit.DepositId] += 1
		return visit(deposit)
	})
}

// Deposits one entry at pin as depositor, answering the deposit's id and its commit, the ingester's mark in it.
func (self *testRecordWorld) depositAt(depositor *testRecordDevice, sealed *sidecar.RecordSealedEntry, pin *bridge.AuthPin) (sidecar.Id, *sidecar.RecordStreamCommit) {
	self.t.Helper()
	batch, err := proto.Marshal(&protocol.RecordDepositBatch{Entries: []*protocol.RecordDeposit{sealed.Deposit()}})
	if err != nil {
		self.t.Fatal(err)
	}
	deposit := &sidecar.RecordStreamDeposit{
		PushId: sidecar.NewId(), DepositorSidecarId: depositor.sidecarId, DepositId: sidecar.NewId(), Batch: sidecar.BlobOf(batch), AuthPin: pin,
	}
	commit, err := self.streams.For(depositor.sidecarId).Deposit(self.t.Context(), self.vaultId, deposit)
	if err != nil {
		self.t.Fatal(err)
	}
	return deposit.DepositId, commit
}

// The ids of the deposits waiting in depositor's ref.
func (self *testRecordWorld) waitingIds(rw *testRecordDevice, depositor *testRecordDevice) []sidecar.Id {
	self.t.Helper()
	ids := []sidecar.Id{}
	for _, deposit := range self.waitingDeposits(rw, depositor.sidecarId) {
		ids = append(ids, deposit.DepositId)
	}
	return ids
}

// One pass of ingest, its writes sent, and the pass that consumes them.
func testRecordIngestThrough(t *testing.T, record *sidecar.SidecarRecord, world *testRecordWorld) {
	t.Helper()
	testRecordIngest(t, record, world)
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	testRecordIngest(t, record, world)
}

// A device that no longer holds the state a deposit was made at, or cannot read it, keeps the deposit whichever read
// failed: it stands, is never opened, and is named once however many passes run, the deposit after it is written and
// consumed, and the mark its depositor prunes by stays below it. A device that holds the state then takes it.
func TestRecordIngestKeepsADepositItCannotJudge(t *testing.T) {
	for _, failed := range []testRecordPastAuth{
		{atErr: sidecar.ErrRecordAuthNotRetained},
		{atErr: errors.New("a state that did not read")},
		{endedErr: sidecar.ErrRecordAuthNotRetained},
	} {
		world := newTestRecordWorld(t)
		short, holder := world.device(true), world.device(true)
		depositor := world.device(false)
		hand := depositor.handChain()
		oldId, _ := world.depositAt(depositor, hand.seal("made at a state gone since"), world.auth.Tip().Pin())
		world.publish()
		world.publish()
		before := world.auth.Tip().Pin().GetVersion()
		newId, _ := world.depositAt(depositor, hand.seal("made at a state still held"), world.auth.Tip().Pin())

		short.auth = func() sidecar.RecordAuthView {
			view := failed
			view.RecordAuthView, view.before = world.auth.Tip(), before
			return &view
		}
		opened := &testRecordOpenedDeposits{RecordStreams: short.tap.RecordStreams, counts: map[sidecar.Id]int{}}
		short.tap.RecordStreams = opened
		record := short.open()
		testRecordIngestThrough(t, record, world)
		testRecordIngestThrough(t, record, world)
		if waiting := world.waitingIds(holder, depositor); !slices.Equal(waiting, []sidecar.Id{oldId}) {
			t.Fatalf("%v: %d deposits wait, not the one alone", failed, len(waiting))
		}
		if got := testRecordTexts(t, world.storedEntries(short.sidecarId)); !slices.Equal(got, []string{"made at a state still held"}) {
			t.Fatalf("%v: the ingester wrote %v", failed, got)
		}
		if reasons := short.alarmReasons(); !slices.Equal(reasons, []sidecar.SidecarRecordAlarm{sidecar.SidecarRecordAlarmDepositUnjudged}) {
			t.Fatalf("%v: a standing deposit raised %v", failed, reasons)
		}
		if opened.counts[oldId] != 0 || opened.counts[newId] == 0 {
			t.Fatalf("%v: the standing deposit was opened %d times, the other %d", failed, opened.counts[oldId], opened.counts[newId])
		}
		lastId, commit := world.depositAt(depositor, hand.seal("later still"), world.auth.Tip().Pin())
		if commit.ConsumedThrough != 0 {
			t.Fatalf("%v: the depositor may prune through %d, past its first deposit", failed, commit.ConsumedThrough)
		}

		testRecordIngestThrough(t, holder.open(), world)
		if waiting := world.waitingIds(holder, depositor); len(waiting) != 0 {
			t.Fatalf("%v: %d deposits wait at a device that holds the state (%s, %s)", failed, len(waiting), oldId, lastId)
		}
		if got := testRecordTexts(t, world.storedEntries(holder.sidecarId)); !slices.Equal(got, []string{"made at a state gone since", "later still"}) {
			t.Fatalf("%v: the device that holds the state wrote %v", failed, got)
		}
		if reasons := holder.alarmReasons(); len(reasons) != 0 {
			t.Fatalf("%v: the device that holds the state raised %v", failed, reasons)
		}
	}
}

// A device consented while its deposit was on the way deposits at a pin where it writes: planned before, the deposit is
// taken as any other of its, and nothing is alarmed.
func TestRecordIngestTakesTheDepositOfADeviceConsentedMeanwhile(t *testing.T) {
	world := newTestRecordWorld(t)
	ingester := world.device(true)
	depositor := world.device(false)
	sealed := depositor.handChain().seal("written before the device was approved")
	repo := world.fixture.Repos[world.vaultId]
	repo.Depositors = slices.DeleteFunc(repo.Depositors, func(sidecarId sidecar.Id) bool { return sidecarId == depositor.sidecarId })
	repo.Readers = append(repo.Readers, depositor.sidecarId)
	repo.Writers = append(repo.Writers, depositor.sidecarId)
	repo.Consented = append(repo.Consented, depositor.sidecarId)
	world.publish()
	world.depositAt(depositor, sealed, world.auth.Tip().Pin())

	testRecordIngestThrough(t, ingester.open(), world)
	if waiting := world.waitingIds(ingester, depositor); len(waiting) != 0 {
		t.Fatalf("%d deposits wait", len(waiting))
	}
	if got := testRecordTexts(t, world.storedEntries(ingester.sidecarId)); !slices.Equal(got, []string{"written before the device was approved"}) {
		t.Fatalf("the ingester wrote %v", got)
	}
	if reasons := ingester.alarmReasons(); len(reasons) != 0 {
		t.Fatalf("the deposit raised %v", reasons)
	}
	entries := world.newReader(nil, nil)
	if read := entries.sync(t, world); len(read) != 1 || len(entries.reasons()) != 0 {
		t.Fatalf("a reader shows %d entries, alarms %v", len(read), entries.reasons())
	}
}

// Beside a deposit that stands, what a state judges and refuses goes as before, each with bad_entry: another writer's
// entry, and a deposit whose pin is off this chain, which this chain contradicts for good.
func TestRecordIngestConsumesABadDepositBesideAStandingOne(t *testing.T) {
	world := newTestRecordWorld(t)
	ingester := world.device(true)
	depositor := world.device(false)
	other := world.device(false)
	hand := depositor.handChain()
	oldId, _ := world.depositAt(depositor, hand.seal("made at a state gone since"), world.auth.Tip().Pin())
	world.publish()
	world.auth.RetainFrom(world.auth.Tip().Pin().GetVersion())
	world.depositAt(depositor, other.handChain().seal("not the depositor's"), world.auth.Tip().Pin())
	forked := world.auth.Tip().Pin()
	forked.Chain[0] ^= 1
	world.depositAt(depositor, hand.seal("off the chain"), forked)

	testRecordIngestThrough(t, ingester.open(), world)
	if waiting := world.waitingIds(ingester, depositor); !slices.Equal(waiting, []sidecar.Id{oldId}) {
		t.Fatalf("%d deposits wait, not the unjudged one alone", len(waiting))
	}
	if stored := world.storedEntries(ingester.sidecarId); len(stored) != 0 {
		t.Fatalf("%d refused entries were written", len(stored))
	}
	reasons := ingester.alarmReasons()
	slices.Sort(reasons)
	if !slices.Equal(reasons, []sidecar.SidecarRecordAlarm{
		sidecar.SidecarRecordAlarmBadEntry, sidecar.SidecarRecordAlarmBadEntry, sidecar.SidecarRecordAlarmDepositUnjudged,
	}) {
		t.Fatalf("the ref raised %v", reasons)
	}
}

// A device that keeps naming a pin nobody retains fills its own ref and holds up nobody: each of its deposits stands,
// named once, another device's in the same pass are written, consumed and marked as ever, and so is what it deposits
// at a pin the state holds.
func TestRecordIngestHoldsUpNobodyForADeviceAtAnOldPin(t *testing.T) {
	world := newTestRecordWorld(t)
	ingester := world.device(true)
	stuck, other := world.device(false), world.device(false)
	oldPin := world.auth.Tip().Pin()
	world.publish()
	world.auth.RetainFrom(world.auth.Tip().Pin().GetVersion())
	hand, otherHand := stuck.handChain(), other.handChain()
	record := ingester.open()
	standing, written := []sidecar.Id{}, []string{}
	// the ref's version of the other device's last deposit, each pass's CONSUME a version of its own
	var consumed uint64
	for index := range 3 {
		depositId, _ := world.depositAt(stuck, hand.seal("at an old pin"), oldPin)
		standing = append(standing, depositId)
		text := fmt.Sprintf("another device's %d", index)
		_, commit := world.depositAt(other, otherHand.seal(text), world.auth.Tip().Pin())
		if commit.ConsumedThrough != consumed {
			t.Fatalf("the other device's mark is %d after %d deposits, not %d", commit.ConsumedThrough, index, consumed)
		}
		consumed = commit.Version
		written = append(written, text)
		testRecordIngestThrough(t, record, world)
	}
	world.depositAt(stuck, hand.seal("at a pin the state holds"), world.auth.Tip().Pin())
	written = append(written, "at a pin the state holds")
	testRecordIngestThrough(t, record, world)
	if waiting := world.waitingIds(ingester, stuck); !slices.Equal(waiting, standing) {
		t.Fatalf("%d deposits of the device wait, not its %d at the old pin", len(waiting), len(standing))
	}
	if waiting := world.waitingIds(ingester, other); len(waiting) != 0 {
		t.Fatalf("%d deposits of the other device wait", len(waiting))
	}
	if got := testRecordTexts(t, world.storedEntries(ingester.sidecarId)); !slices.Equal(got, written) {
		t.Fatalf("the ingester wrote %v, not %v", got, written)
	}
	ingester.stateLock.Lock()
	defer ingester.stateLock.Unlock()
	if len(ingester.alarms) != 1 || ingester.alarms[0].Reason != sidecar.SidecarRecordAlarmDepositUnjudged || *ingester.alarms[0].SidecarId != stuck.sidecarId {
		t.Fatalf("%d alarms, not one naming the device", len(ingester.alarms))
	}
}

// A vault's merge closes its source, so while a device with a right there has a deposit this one cannot judge it
// refuses, naming the device, with nothing written. Ending that device's right lets it go on: the rest merges, and
// what the device left standing is counted, alarmed and still in the source.
func TestRecordVaultMergeNamesADeviceWhoseDepositItCannotJudge(t *testing.T) {
	merge := newTestRecordMerge(t)
	source := merge.source
	depositor, writer := source.device(false), source.device(true)
	merge.know(depositor, writer)
	hand := depositor.handChain()
	standing := []sidecar.Id{}
	for range 2 {
		depositId, _ := source.depositAt(depositor, hand.seal("at an old pin"), source.auth.Tip().Pin())
		standing = append(standing, depositId)
	}
	source.publish()
	source.auth.RetainFrom(source.auth.Tip().Pin().GetVersion())
	writerRecord := writer.open()
	testRecordAppend(t, writerRecord, testRecordNote(nil, "the writer's own"))
	if err := writerRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	result, err := merge.run(nil)
	if !errors.Is(err, sidecar.ErrStorageMergeRefused) || !strings.Contains(err.Error(), depositor.sidecarId.String()) {
		t.Fatalf("the merge did %+v, %v", result, err)
	}
	if entries := merge.destination.newReader(nil, nil).sync(t, merge.destination); len(entries) != 0 {
		t.Fatalf("a refused merge wrote %d entries", len(entries))
	}

	repo := source.fixture.Repos[source.vaultId]
	repo.Depositors = slices.DeleteFunc(repo.Depositors, func(sidecarId sidecar.Id) bool { return sidecarId == depositor.sidecarId })
	source.publish()
	result, err = merge.run(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Unjudged) != 1 || *result.Unjudged[0] != (sidecar.RecordMergeUnjudged{SidecarId: depositor.sidecarId, DepositCount: 2, EntryCount: 2}) {
		t.Fatalf("the merge names %+v as left standing", result.Unjudged)
	}
	if reasons := merge.reasons(); !slices.Equal(reasons, []sidecar.SidecarRecordAlarm{sidecar.SidecarRecordAlarmDepositUnjudged}) {
		t.Fatalf("the merge raised %v", reasons)
	}
	if waiting := source.waitingIds(writer, depositor); !slices.Equal(waiting, standing) {
		t.Fatalf("%d deposits stand in the source", len(waiting))
	}
	entries := merge.destination.newReader(nil, nil).sync(t, merge.destination)
	if len(entries) != 1 || testRecordMergeText(t, entries[0]) != "the writer's own" {
		t.Fatalf("the merge brought %d entries", len(entries))
	}
}

// A state that merely failed to read is no answer about a deposit, whatever right its device still has: the merge ends
// with that failure and closes nothing, and another run, which reads it, brings the deposit.
func TestRecordVaultMergeEndsOnAStateThatDidNotRead(t *testing.T) {
	merge := newTestRecordMerge(t)
	source := merge.source
	depositor := source.device(false)
	merge.know(depositor)
	source.depositAt(depositor, depositor.handChain().seal("deposited"), source.auth.Tip().Pin())
	repo := source.fixture.Repos[source.vaultId]
	repo.Depositors = slices.DeleteFunc(repo.Depositors, func(sidecarId sidecar.Id) bool { return sidecarId == depositor.sidecarId })
	source.publish()
	errRead := errors.New("the state's file did not read")
	before := source.auth.Tip().Pin().GetVersion()
	for _, failed := range []testRecordPastAuth{{before: before, atErr: errRead}, {before: before, endedErr: errRead}} {
		merge.sourceAuth = func() sidecar.RecordAuthView {
			failed.RecordAuthView = source.auth.Tip()
			return &failed
		}
		result, err := merge.run(nil)
		if !errors.Is(err, errRead) || errors.Is(err, sidecar.ErrStorageMergeRefused) {
			t.Fatalf("the merge did %+v, %v", result, err)
		}
		if merge.standing() != 0 || merge.head() != nil || len(merge.reasons()) != 0 {
			t.Fatalf("a merge that could not read its source's state wrote, or raised %v", merge.reasons())
		}
	}
	merge.sourceAuth = nil
	if result, err := merge.run(nil); err != nil || len(result.Unjudged) != 0 {
		t.Fatalf("the merge run again did %+v, %v", result, err)
	}
	entries := merge.destination.newReader(nil, nil).sync(t, merge.destination)
	if len(entries) != 1 || testRecordMergeText(t, entries[0]) != "deposited" {
		t.Fatalf("the merge run again brought %d entries", len(entries))
	}
}

// A deposit left standing costs evs no read: a pass that opens none asks for the ref's head and nothing else, however
// many stand, and one that opens some asks for those alone.
func TestRecordEvsStreamsFetchesNoDepositLeftStanding(t *testing.T) {
	const depositCount = 3
	ctx := t.Context()
	world := newRecordEvsWorld(t)
	repoId, err := world.NewRepo(ctx)
	if err != nil {
		t.Fatal(err)
	}
	depositorId, ingesterId := sidecar.NewId(), sidecar.NewId()
	if err := world.Grant(repoId, depositorId, sidecartest.RecordStreamsScope{Deposit: true}); err != nil {
		t.Fatal(err)
	}
	if err := world.Grant(repoId, ingesterId, sidecartest.RecordStreamsScope{Read: true, Write: true}); err != nil {
		t.Fatal(err)
	}
	depositor := world.For(depositorId)
	// opening the ingester's client moves the world's pin past it
	pin := world.Pin()
	for i := range depositCount {
		deposit := &sidecar.RecordStreamDeposit{
			PushId: sidecar.NewEvsPushId(), DepositorSidecarId: depositorId, DepositId: sidecar.Id(sidecar.NewEvsRandomToken()),
			Batch: sidecar.BlobOf([]byte{byte(i)}), AuthPin: pin,
		}
		if _, err := depositor.Deposit(ctx, repoId, deposit); err != nil {
			t.Fatal(err)
		}
	}
	ingester := world.For(ingesterId)
	// the versions opened, and what the read sent
	read := func(opens func(deposit *sidecar.RecordStreamDepositVersion) bool) ([]uint64, []string) {
		versions := []uint64{}
		sentBefore := len(world.sent())
		err := ingester.ReadDeposits(ctx, repoId, depositorId, opens, func(deposit *sidecar.RecordStreamDepositVersion) error {
			versions = append(versions, deposit.Version)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return versions, world.sent()[sentBefore:]
	}
	// the walk to the ref's head, kept by the ingester's cursor
	if versions, _ := read(nil); !slices.Equal(versions, []uint64{1, 2, 3}) {
		t.Fatalf("a read of every deposit opened %v", versions)
	}
	asked := 0
	none, noneSent := read(func(deposit *sidecar.RecordStreamDepositVersion) bool {
		asked += 1
		if deposit.Batch != nil || deposit.Version != uint64(asked) || !proto.Equal(deposit.AuthPin, pin) {
			t.Errorf("asked of %+v", deposit)
		}
		return false
	})
	if len(none) != 0 || asked != depositCount {
		t.Fatalf("a read that opens none opened %v, asked of %d", none, asked)
	}
	one, oneSent := read(func(deposit *sidecar.RecordStreamDepositVersion) bool { return deposit.Version == 2 })
	if !slices.Equal(one, []uint64{2}) {
		t.Fatalf("a read that opens the second opened %v", one)
	}
	all, allSent := read(nil)
	if len(all) != depositCount {
		t.Fatalf("a read of every deposit opened %v", all)
	}
	t.Logf("requests to open none %d, one %d, all %d of %d: %v", len(noneSent), len(oneSent), len(allSent), depositCount, noneSent)
	perDeposit := len(oneSent) - len(noneSent)
	if perDeposit < 1 || len(allSent) != len(noneSent)+depositCount*perDeposit {
		t.Fatalf("requests to open none %d, one %d, all %d", len(noneSent), len(oneSent), len(allSent))
	}
}

// Two saved settings after a deposit nobody here keeps the state of its pin. The rows still say that its depositor could
// file there: one that may today has it taken in, and every device then holds its entries judged. One removed since
// stands, named once and counted, and nothing of it is lost.
func TestRecordIngestTakesADepositItsRowsVouchFor(t *testing.T) {
	world := newTestRecordPastWorld(t)
	gone := world.device(false)
	gone.auth = world.network.Running
	world.network.AdmitDevice(nil, world.memberId, gone.sidecarId, gone.key)
	world.write(world.helper, 2, "helper")
	world.write(gone, 1, "gone")
	standing := world.waitingIds(world.laptop, gone)
	world.network.Revoke(world.laptop.sidecarId, gone.sidecarId, 0)
	world.network.SaveConfig()
	world.network.SaveConfig()

	world.laptop.auth = world.network.Started
	record := world.laptop.cold()
	for range 2 {
		testRecordIngestThrough(t, record, world.testRecordWorld)
	}
	if waiting := world.waitingIds(world.laptop, world.helper); len(waiting) != 0 {
		t.Errorf("%d deposits of a device that may file still wait", len(waiting))
	}
	if waiting := world.waitingIds(world.laptop, gone); len(standing) == 0 || !slices.Equal(waiting, standing) {
		t.Errorf("the removed device's deposits are %v, not %v", waiting, standing)
	}
	counts := record.Ingester().StandingDeposits(world.vaultId)
	if len(counts) != 1 || counts[0].DepositorSidecarId != gone.sidecarId || counts[0].DepositCount != len(standing) {
		t.Errorf("it counts %+v as standing", counts)
	}
	if reasons := world.laptop.alarmReasons(); !slices.Equal(reasons, []sidecar.SidecarRecordAlarm{sidecar.SidecarRecordAlarmDepositUnjudged}) {
		t.Errorf("it raised %v", reasons)
	}
	world.check("a new device", world.start(world.fresh), []string{"helper 1", "helper 2"}, nil)
}

// A device that takes deposits in hears, while evs hasn't answered it yet, that their depositor's key was stolen before it
// filed them. It judges them by what it knows as it opens them: they are refused, as in a pass that starts after that.
func TestRecordIngestRefusesADepositOfADeviceItHearsIsStolen(t *testing.T) {
	world := newTestRecordPastWorld(t)
	since := world.network.SaveConfig()
	world.write(world.helper, 1, "helper")
	if waiting := world.waitingIds(world.laptop, world.helper); len(waiting) != 1 {
		t.Fatalf("%d deposits wait", len(waiting))
	}
	record := world.laptop.open()
	heard := false
	world.laptop.tap.setListing(func(repoId sidecar.Id) {
		if repoId != world.vaultId || heard {
			return
		}
		heard = true
		world.network.Revoke(world.laptop.sidecarId, world.helper.sidecarId, since)
	})
	defer world.laptop.tap.setListing(nil)
	testRecordIngest(t, record, world.testRecordWorld)
	if !heard {
		t.Fatal("the pass never asked evs for the vault's streams")
	}
	if waiting := world.waitingIds(world.laptop, world.helper); len(waiting) != 0 {
		t.Errorf("%d deposits still wait", len(waiting))
	}
	if reasons := world.laptop.alarmReasons(); !slices.Equal(reasons, []sidecar.SidecarRecordAlarm{sidecar.SidecarRecordAlarmBadEntry}) {
		t.Errorf("it raised %v", reasons)
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.check("a new device", world.start(world.fresh), []string{}, nil)
}
