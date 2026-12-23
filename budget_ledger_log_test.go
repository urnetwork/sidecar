//go:build !ios_extension && !sidecar_http && !js

// The budget ledger on its network's log (DESIGN-COMPUTE §53.2, A4): a hold or settlement appends the rows it changes,
// shares its sync with the others waiting, and is there after any cut once its caller heard of it.

package sidecar

import (
	"errors"
	"slices"
	"sync"
	"testing"
	"time"
)

// A ledger on disk's network, on a clock of its own.
func openTestDiskLedger(t *testing.T, disk *testDisk, keyStore *fakeKeyStore) (*BudgetLedger, *recordTestClock) {
	t.Helper()
	store := storeOf(t, openNetworkLogTestInstance(t, disk, keyStore), testNetworkId, budgetComponentName)
	clock := &recordTestClock{at: time.Date(2026, time.November, 27, 23, 0, 0, 0, time.UTC)}
	ledger, err := NewBudgetLedger(&BudgetLedgerArgs{Store: store, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	return ledger, clock
}

// However many tallies the ledger holds, a hold and its settlement append about the rows they change, and one sync
// each.
func TestBudgetLedgerAppendsWhatChanges(t *testing.T) {
	disk, keyStore := newNetworkLogTestDisk(t)
	ledger, clock := openTestDiskLedger(t, disk, keyStore)
	device := NewId()
	for range 200 {
		if err := ledger.Hold(NewId(), testBudgetAgentCall(NewId(), NewId(), clock.Now()), testBudgetUsd(0.01)); err != nil {
			t.Fatal(err)
		}
	}
	whole, err := ledger.encodeWhole(ledger.state)
	if err != nil {
		t.Fatal(err)
	}
	// the next change goes beside a whole just written
	if err := ledger.fold(); err != nil {
		t.Fatal(err)
	}
	call, budgets := NewId(), testBudgetAgentCall(device, NewId(), clock.Now())
	for _, step := range []func() error{
		func() error { return ledger.Hold(call, budgets, testBudgetUsd(0.01)) },
		func() error { return ledger.Settle(call, testBudgetUsd(0.01)) },
	} {
		syncs, byteCount := disk.syncCount(), disk.logByteCount()
		if err := step(); err != nil {
			t.Fatal(err)
		}
		if count := disk.syncCount() - syncs; count != 1 {
			t.Errorf("one change made %d syncs", count)
		}
		if appended := disk.logByteCount() - byteCount; appended <= 0 || len(whole)/20 < appended {
			t.Errorf("one change appended %d bytes beside a ledger of %d", appended, len(whole))
		}
	}
}

// Holds made at once share a sync, each counted in the room the next one sees.
func TestBudgetLedgerHoldsShareASync(t *testing.T) {
	disk, keyStore := newNetworkLogTestDisk(t)
	ledger, clock := openTestDiskLedger(t, disk, keyStore)
	device := NewId()
	if err := ledger.Hold(NewId(), testBudgetAgentCall(device, NewId(), clock.Now()), testBudgetUsd(0.01)); err != nil {
		t.Fatal(err)
	}
	const callCount = 50
	appended := 0
	allAppended := make(chan struct{})
	disk.stateLock.Lock()
	disk.onAppended = func() {
		disk.stateLock.Lock()
		defer disk.stateLock.Unlock()
		if appended += 1; appended == callCount {
			close(allAppended)
		}
	}
	// the first sync ends once every call has appended, so the second covers all the rest
	disk.onAppendSync = func() { <-allAppended }
	disk.stateLock.Unlock()
	before := disk.syncCount()
	var calls sync.WaitGroup
	for range callCount {
		calls.Go(func() {
			if err := ledger.Hold(NewId(), testBudgetAgentCall(device, NewId(), clock.Now()), testBudgetUsd(0.01)); err != nil {
				t.Error(err)
			}
		})
	}
	calls.Wait()
	if count := disk.syncCount() - before; 2 < count {
		t.Errorf("%d holds made %d syncs", callCount, count)
	}
}

// A hold whose sync fails is refused and not counted, and one after it is.
func TestBudgetLedgerForgetsAFailedHold(t *testing.T) {
	disk, keyStore := newNetworkLogTestDisk(t)
	ledger, clock := openTestDiskLedger(t, disk, keyStore)
	budgets := testBudgetAgentCall(NewId(), NewId(), clock.Now())
	room := ledger.Room(budgets[0])
	if err := ledger.Hold(NewId(), budgets, testBudgetUsd(1)); err != nil {
		t.Fatal(err)
	}
	// the append, then its sync
	disk.stateLock.Lock()
	disk.faultAt = disk.steps + 2
	disk.stateLock.Unlock()
	failed := NewId()
	if err := ledger.Hold(failed, budgets, testBudgetUsd(1)); err == nil {
		t.Fatal("a hold whose sync failed was answered")
	}
	if got := ledger.Room(budgets[0]); got != room-testBudgetUsd(1) {
		t.Errorf("the room is %d with a hold that did not take, want %d", got, room-testBudgetUsd(1))
	}
	if err := ledger.Hold(failed, budgets, testBudgetUsd(1)); err != nil {
		t.Errorf("the hold asked again: %v", err)
	}
	if got := ledger.Room(budgets[0]); got != room-2*testBudgetUsd(1) {
		t.Errorf("the room is %d with both holds", got)
	}
}

// MANY-2 for the ledger: the power cut at every step of holds, settlements, a release and the whole's rewrite. After the
// restart the room is that of some whole prefix of the calls, at or past the last whose caller heard.
func TestBudgetLedgerSurvivesACutAtEveryStep(t *testing.T) {
	enrolled, keyStore := newNetworkLogTestDisk(t)
	device, agent := NewId(), NewId()
	calls := []Id{NewId(), NewId(), NewId()}
	run := func(disk *testDisk, dieAfter int) (rooms []uint64, heard int) {
		ledger, clock := openTestDiskLedger(t, disk, keyStore)
		if dieAfter != 0 {
			disk.dieAt = disk.steps + dieAfter
		}
		budgets := testBudgetAgentCall(device, agent, clock.Now())
		rooms = []uint64{ledger.Room(budgets[0])}
		for _, step := range []func() error{
			func() error { return ledger.Hold(calls[0], budgets, testBudgetUsd(1)) },
			func() error { return ledger.Hold(calls[1], budgets, testBudgetUsd(0.5)) },
			func() error { return ledger.Settle(calls[0], testBudgetUsd(0.25)) },
			func() error { return ledger.fold() },
			func() error { return ledger.Hold(calls[2], budgets, testBudgetUsd(0.125)) },
			func() error { return ledger.Release(calls[1]) },
		} {
			if step() != nil {
				return rooms, heard
			}
			rooms = append(rooms, ledger.Room(budgets[0]))
			heard += 1
		}
		return rooms, heard
	}
	whole := enrolled.clone()
	before := whole.steps
	allRooms, _ := run(whole, 0)
	for dieAfter := 1; dieAfter <= whole.steps-before; dieAfter += 1 {
		disk := enrolled.clone()
		_, heard := run(disk, dieAfter)
		for _, cut := range testDiskCuts {
			restarted := disk.clone()
			restarted.reboot(cut)
			ledger, clock := openTestDiskLedger(t, restarted, keyStore)
			room := ledger.Room(testBudgetAgentCall(device, agent, clock.Now())[0])
			if !slices.Contains(allRooms[heard:min(heard+2, len(allRooms))], room) {
				t.Fatalf("died after %d steps, cut %d: the room is %d, its callers heard %d of %v", dieAfter, cut, room, heard, allRooms)
			}
		}
	}
}

// The private formats take the ledger's file only as the whole of it, so a ledger with changes beside it is refused
// them rather than read short.
func TestBudgetLedgerPrivateFormatRefusesChanges(t *testing.T) {
	disk, keyStore := newNetworkLogTestDisk(t)
	ledger, clock := openTestDiskLedger(t, disk, keyStore)
	budgets := testBudgetAgentCall(NewId(), NewId(), clock.Now())
	for range 2 {
		if err := ledger.Hold(NewId(), budgets, testBudgetUsd(0.01)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := readBudgetLedgerState(ledger.store, ledger.settings); !errors.Is(err, ErrBudgetLedgerUnreadable) {
		t.Errorf("a ledger with changes read as whole: %v", err)
	}
	if err := ledger.fold(); err != nil {
		t.Fatal(err)
	}
	if _, err := readBudgetLedgerState(ledger.store, ledger.settings); err != nil {
		t.Errorf("a whole ledger: %v", err)
	}
}
