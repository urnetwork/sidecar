//go:build !sidecar_http && !sidecar_page && !ios_extension

// StorageClockCheck's two views (QD-1550, storage-plan-holder-clock; QD-1715, storage-host-holder-clock-maxerror): the
// request paths' always sure; the deleting jobs' by the step check on every OS, unsure at the start and through
// StepHoldTimeout after a step, never for a sleep or a slew, and where the OS keeps a synchronization state unsure
// while it says unsynchronized, its maximum error reported and never bounded; each sure stretch with a channel of its
// own; unsure once closed; and this OS's clocks read. A fake OS clock follows the fake clock, so the fake clock moves
// every view, and a test steps the OS's wall clock by an offset of its own.

package sidecar_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The OS's clocks as a test sets them: the wall clock and a monotonic clock that follow the fake clock, the wall one
// moved by an offset a step sets, and the synchronization state.
type storageTestOsClock struct {
	clock *sidecartest.FakeClock
	start time.Time

	stateLock  sync.Mutex
	wallOffset time.Duration
	monoOffset time.Duration
	wallKnown  bool
	syncKnown  bool
	synced     bool
	maxError   time.Duration
}

func newStorageTestOsClock(clock *sidecartest.FakeClock) *storageTestOsClock {
	return &storageTestOsClock{clock: clock, start: clock.Now(), wallKnown: true}
}

func (self *storageTestOsClock) Read() sidecar.StorageOsClockReading {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	now := self.clock.Now()
	return sidecar.StorageOsClockReading{
		SyncKnown: self.syncKnown,
		Synced:    self.synced,
		MaxError:  self.maxError,
		WallKnown: self.wallKnown,
		Wall:      now.Add(self.wallOffset),
		Monotonic: now.Sub(self.start) + self.monoOffset,
	}
}

func (self *storageTestOsClock) update(f func(osClock *storageTestOsClock)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	f(self)
}

// Whether channel is closed, read with no wait.
func storageTestClosed(channel <-chan struct{}) bool {
	select {
	case <-channel:
		return true
	default:
		return false
	}
}

// A check's deletion view, failing the test where it is not as wanted.
func storageTestExpectDeletion(t *testing.T, check sidecar.ClockCheck, sure bool, offset time.Duration, known bool) {
	t.Helper()
	gotOffset, gotKnown := check.Offset()
	if check.Sure() != sure || gotOffset != offset || gotKnown != known || storageTestClosed(check.UnsureChannel()) == sure {
		t.Fatalf("sure %v, offset %v known %v, channel closed %v; want sure %v, offset %v known %v", check.Sure(), gotOffset, gotKnown, storageTestClosed(check.UnsureChannel()), sure, offset, known)
	}
}

// A check on a fake clock and a fake OS clock, closed at the test's end.
func newStorageTestClockCheck(t *testing.T, settings *sidecar.StorageClockSettings, prepare func(osClock *storageTestOsClock)) (*sidecar.StorageClockCheck, *sidecartest.FakeClock, *storageTestOsClock) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	osClock := newStorageTestOsClock(clock)
	if prepare != nil {
		osClock.update(prepare)
	}
	check := sidecar.NewStorageClockCheck(context.Background(), clock, osClock, settings)
	t.Cleanup(check.Close)
	return check, clock, osClock
}

func TestStorageClockRequestViewIsAlwaysSure(t *testing.T) {
	// an OS that reads nothing: the deletion view is unknown, the request view sure whatever happens
	check, clock, osClock := newStorageTestClockCheck(t, nil, func(osClock *storageTestOsClock) { osClock.wallKnown = false })
	request := check.RequestCheck()
	for _, step := range []func(){
		func() {},
		func() { clock.Advance(10 * time.Second) },
		func() {
			osClock.update(func(osClock *storageTestOsClock) { osClock.wallKnown = true; osClock.wallOffset = time.Hour })
			clock.Advance(10 * time.Second)
		},
		func() {
			osClock.update(func(osClock *storageTestOsClock) { osClock.wallOffset = -time.Hour })
			clock.Advance(time.Second)
		},
	} {
		step()
		offset, known := request.Offset()
		if !request.Sure() || offset != 0 || !known || storageTestClosed(request.UnsureChannel()) {
			t.Fatalf("the request view: sure %v, offset %v known %v", request.Sure(), offset, known)
		}
	}
	if check.DeletionCheck().Sure() {
		t.Fatal("the deletion view is sure across steps")
	}
}

func TestStorageClockDeletionViewTakesTheOsUnsyncAndNoBoundOnItsMaxError(t *testing.T) {
	check, clock, osClock := newStorageTestClockCheck(t, nil, func(osClock *storageTestOsClock) {
		osClock.syncKnown = true
		osClock.synced = true
		osClock.maxError = 10 * time.Millisecond
	})
	deletion := check.DeletionCheck()
	// one reading is no measurement, the OS's word or not
	storageTestExpectDeletion(t, deletion, false, 0, false)
	clock.Advance(time.Second)
	storageTestExpectDeletion(t, deletion, true, 10*time.Millisecond, true)
	firstStretch := deletion.UnsureChannel()
	// the kernel grows maxerror between a daemon's updates: reported, never bounded (QD-1715)
	for _, maxError := range []time.Duration{60 * time.Millisecond, time.Second, 15 * time.Second} {
		osClock.update(func(osClock *storageTestOsClock) { osClock.maxError = maxError })
		clock.Advance(time.Second)
		storageTestExpectDeletion(t, deletion, true, maxError, true)
	}
	if storageTestClosed(firstStretch) || deletion.UnsureChannel() != firstStretch {
		t.Fatal("a growing maximum error ended the sure stretch")
	}
	// STA_UNSYNC or TIME_ERROR: unknown, the stretch's channel closed
	osClock.update(func(osClock *storageTestOsClock) { osClock.synced = false; osClock.maxError = 16 * time.Second })
	clock.Advance(time.Second)
	storageTestExpectDeletion(t, deletion, false, 0, false)
	if !storageTestClosed(firstStretch) {
		t.Fatal("the sure stretch's channel stayed open past an unsynchronized clock")
	}
	// synchronized again with no step between: sure at once, the step check having read on, with a new channel
	osClock.update(func(osClock *storageTestOsClock) { osClock.synced = true; osClock.maxError = 5 * time.Millisecond })
	clock.Advance(time.Second)
	storageTestExpectDeletion(t, deletion, true, 5*time.Millisecond, true)
	if deletion.UnsureChannel() == firstStretch {
		t.Fatal("a new sure stretch took the old channel")
	}
	// a step on a synchronized clock holds the deletions as on any OS
	osClock.update(func(osClock *storageTestOsClock) { osClock.wallOffset = time.Minute })
	clock.Advance(time.Second)
	storageTestExpectDeletion(t, deletion, false, time.Minute, true)
	clock.Advance(sidecar.DefaultStorageClockSettings().StepHoldTimeout - time.Second)
	storageTestExpectDeletion(t, deletion, false, time.Minute, true)
	clock.Advance(time.Second)
	storageTestExpectDeletion(t, deletion, true, 5*time.Millisecond, true)
}

func TestStorageClockDeletionViewSeesAStepMadeWhileUnsynchronized(t *testing.T) {
	check, clock, osClock := newStorageTestClockCheck(t, nil, func(osClock *storageTestOsClock) {
		osClock.syncKnown = true
		osClock.synced = true
		osClock.maxError = time.Millisecond
	})
	deletion := check.DeletionCheck()
	clock.Advance(time.Second)
	storageTestExpectDeletion(t, deletion, true, time.Millisecond, true)
	osClock.update(func(osClock *storageTestOsClock) { osClock.synced = false })
	clock.Advance(time.Second)
	storageTestExpectDeletion(t, deletion, false, 0, false)
	// the daemon steps the clock as it syncs again: held, not sure
	osClock.update(func(osClock *storageTestOsClock) { osClock.synced = true; osClock.wallOffset = -10 * time.Second })
	clock.Advance(time.Second)
	storageTestExpectDeletion(t, deletion, false, 10*time.Second, true)
}

func TestStorageClockDeletionViewHoldsAfterAStep(t *testing.T) {
	settings := sidecar.DefaultStorageClockSettings()
	settings.SampleInterval = time.Minute
	check, clock, osClock := newStorageTestClockCheck(t, settings, nil)
	deletion := check.DeletionCheck()
	// one reading is no measurement
	storageTestExpectDeletion(t, deletion, false, 0, false)
	clock.Advance(time.Minute)
	storageTestExpectDeletion(t, deletion, true, 0, true)
	sure := deletion.UnsureChannel()
	for _, step := range []time.Duration{time.Minute, -time.Minute} {
		osClock.update(func(osClock *storageTestOsClock) { osClock.wallOffset += step })
		clock.Advance(time.Minute)
		storageTestExpectDeletion(t, deletion, false, step.Abs(), true)
		if !storageTestClosed(sure) {
			t.Fatal("the sure stretch's channel stayed open past a step")
		}
		// held for StepHoldTimeout by the monotonic clock from the step's sample
		clock.Advance(settings.StepHoldTimeout - time.Minute)
		storageTestExpectDeletion(t, deletion, false, step.Abs(), true)
		clock.Advance(time.Minute)
		storageTestExpectDeletion(t, deletion, true, 0, true)
		if deletion.UnsureChannel() == sure {
			t.Fatal("a new sure stretch took the old channel")
		}
		sure = deletion.UnsureChannel()
	}
}

func TestStorageClockDeletionViewTakesNoSleepOrSlewForAStep(t *testing.T) {
	settings := sidecar.DefaultStorageClockSettings()
	settings.SampleInterval = 8 * time.Hour
	check, clock, osClock := newStorageTestClockCheck(t, settings, nil)
	deletion := check.DeletionCheck()
	clock.Advance(8 * time.Hour)
	storageTestExpectDeletion(t, deletion, true, 0, true)
	// eight hours asleep between two samples, both clocks counting through it, and a time daemon's slew of 10 s
	// across them, within its 500 ppm: no step
	osClock.update(func(osClock *storageTestOsClock) { osClock.wallOffset = 10 * time.Second })
	clock.Advance(8 * time.Hour)
	storageTestExpectDeletion(t, deletion, true, 0, true)
	// 20 s across the next eight hours is past the slew, a step
	osClock.update(func(osClock *storageTestOsClock) { osClock.wallOffset = 30 * time.Second })
	clock.Advance(8 * time.Hour)
	storageTestExpectDeletion(t, deletion, false, 20*time.Second, true)
}

func TestStorageClockDeletionViewTakesAMonotonicFallForAStep(t *testing.T) {
	check, clock, osClock := newStorageTestClockCheck(t, nil, nil)
	deletion := check.DeletionCheck()
	clock.Advance(time.Second)
	storageTestExpectDeletion(t, deletion, true, 0, true)
	// a monotonic clock that ran back, which no OS should show: the closed direction
	osClock.update(func(osClock *storageTestOsClock) { osClock.monoOffset = -time.Hour; osClock.wallOffset = -time.Hour })
	clock.Advance(time.Second)
	if deletion.Sure() {
		t.Fatal("sure across a monotonic clock that ran back")
	}
}

func TestStorageClockDeletionViewIsUnsureWhileTheOsReadsNothing(t *testing.T) {
	check, clock, osClock := newStorageTestClockCheck(t, nil, nil)
	deletion := check.DeletionCheck()
	clock.Advance(time.Second)
	storageTestExpectDeletion(t, deletion, true, 0, true)
	osClock.update(func(osClock *storageTestOsClock) { osClock.wallKnown = false })
	clock.Advance(time.Second)
	storageTestExpectDeletion(t, deletion, false, 0, false)
	// a reading again is a baseline: one more before it measures
	osClock.update(func(osClock *storageTestOsClock) { osClock.wallKnown = true })
	clock.Advance(time.Second)
	storageTestExpectDeletion(t, deletion, false, 0, false)
	clock.Advance(time.Second)
	storageTestExpectDeletion(t, deletion, true, 0, true)
}

// A closed check sees no step, so its deletion view is unsure and what it was sure of is cancelled; the request view
// stands.
func TestStorageClockCloseTurnsTheDeletionViewUnsure(t *testing.T) {
	check, clock, _ := newStorageTestClockCheck(t, nil, nil)
	clock.Advance(time.Second)
	storageTestExpectDeletion(t, check.DeletionCheck(), true, 0, true)
	sure := check.DeletionCheck().UnsureChannel()
	check.Close()
	if timers := clock.PendingTimers(); len(timers) != 0 {
		t.Fatalf("%d timers after the close", len(timers))
	}
	storageTestExpectDeletion(t, check.DeletionCheck(), false, 0, false)
	if !storageTestClosed(sure) {
		t.Fatal("the sure stretch's channel stayed open past the close")
	}
	clock.Advance(time.Minute)
	check.Close()
	storageTestExpectDeletion(t, check.DeletionCheck(), false, 0, false)
	if !check.RequestCheck().Sure() || storageTestClosed(check.RequestCheck().UnsureChannel()) {
		t.Fatal("the request view after the close")
	}
}

// An OS clock whose reading, once a test asks, waits for the test.
type storageTestHeldOsClock struct {
	osClock *storageTestOsClock

	stateLock sync.Mutex
	// non-nil while the next reading waits: closed as it starts, and what it waits on
	started chan struct{}
	release chan struct{}
}

func (self *storageTestHeldOsClock) Read() sidecar.StorageOsClockReading {
	started, release := func() (chan struct{}, chan struct{}) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		started, release := self.started, self.release
		self.started, self.release = nil, nil
		return started, release
	}()
	if started != nil {
		close(started)
		<-release
	}
	return self.osClock.Read()
}

// Has the next reading wait, answering when it starts and how to let it go.
func (self *storageTestHeldOsClock) hold() (started chan struct{}, release chan struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.started, self.release = make(chan struct{}), make(chan struct{})
	return self.started, self.release
}

// A sample still reading the OS as the check closes changes nothing once its reading comes.
func TestStorageClockASampleRunningAtTheCloseChangesNothing(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	osClock := &storageTestHeldOsClock{osClock: newStorageTestOsClock(clock)}
	check := sidecar.NewStorageClockCheck(context.Background(), clock, osClock, nil)
	t.Cleanup(check.Close)
	started, release := osClock.hold()
	advanced := make(chan struct{}, 1)
	go func() {
		// the sample this fires would find the view sure
		clock.Advance(time.Second)
		advanced <- struct{}{}
	}()
	storageTestReceive(t, started)
	check.Close()
	close(release)
	storageTestReceive(t, advanced)
	storageTestExpectDeletion(t, check.DeletionCheck(), false, 0, false)
	if timers := clock.PendingTimers(); len(timers) != 0 {
		t.Fatalf("%d timers after the close", len(timers))
	}
}

// This OS's clocks answer, and its monotonic clock does not run back.
func TestStorageClockReadsThisOs(t *testing.T) {
	osClock := sidecar.NewStorageOsClock()
	first := osClock.Read()
	second := osClock.Read()
	if !first.WallKnown || !second.WallKnown {
		t.Fatalf("this OS's wall clock read nothing: %+v", first)
	}
	if second.Monotonic < first.Monotonic {
		t.Fatalf("the monotonic clock ran back: %v, then %v", first.Monotonic, second.Monotonic)
	}
	if skew := first.Wall.Sub(time.Now()).Abs(); time.Minute < skew {
		t.Fatalf("the wall clock reads %v from time's", skew)
	}
	if first.SyncKnown && first.Synced && first.MaxError < 0 {
		t.Fatalf("a negative maximum error %v", first.MaxError)
	}
}
