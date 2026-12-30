//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// The two reasons a session's text is held for on this device, on a running Sidecar with its own journal and caps
// (session_cap.go's holds): that the store in use is not known yet, which ends when the tier's first answer names it, and
// that the store has no room or is away, which that answer does not end. The clock is the test's and fires nothing but the
// limits' refresh the test releases, so what leaves leaves by the signal alone.

package sidecar

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The limits test's clock, counting the caps' checks armed for soon.
type testStoreKnownClock struct {
	*storageLimitsHostTestClock
	soon time.Duration

	countLock sync.Mutex
	soonCount int
	// those of them that nobody stopped
	standing map[int]bool
	// the newest of them, which runSoon runs
	soonest func()
}

func (self *testStoreKnownClock) AfterFunc(timeout time.Duration, function func()) (stop func() bool) {
	stopTimer := self.storageLimitsHostTestClock.AfterFunc(timeout, function)
	if timeout != self.soon {
		return stopTimer
	}
	self.countLock.Lock()
	defer self.countLock.Unlock()
	self.soonCount += 1
	check := self.soonCount
	self.standing[check] = true
	self.soonest = function
	return func() bool {
		self.countLock.Lock()
		defer self.countLock.Unlock()
		delete(self.standing, check)
		return stopTimer()
	}
}

func (self *testStoreKnownClock) checksSoon() int {
	self.countLock.Lock()
	defer self.countLock.Unlock()
	return self.soonCount
}

// Whether one check alone is due soon, and it was armed after the first one, which the start arms.
func (self *testStoreKnownClock) dueAnew() bool {
	self.countLock.Lock()
	defer self.countLock.Unlock()
	return len(self.standing) == 1 && !self.standing[1]
}

// Runs the check of the caps that is due soon.
func (self *testStoreKnownClock) runSoon() {
	self.countLock.Lock()
	check := self.soonest
	self.countLock.Unlock()
	check()
}

// A running Sidecar that knows no tier, its caps' check due soon, with one session body whose header left and whose text
// is held.
func newTestStoreKnownWorld(t *testing.T) (*Sidecar, *storageLimitsHostTestApi, *testStoreKnownClock, *testRecordBodyWorld) {
	t.Helper()
	instance, enrollment := newTestEnrolledInstance(t)
	clock := &testStoreKnownClock{
		storageLimitsHostTestClock: &storageLimitsHostTestClock{fixedClock: fixedClock{at: time.Now()}, armed: NewMonitorValue(0)},
		soon:                       977 * time.Millisecond,
		standing:                   map[int]bool{},
	}
	api := &storageLimitsHostTestApi{}
	settings := testSidecarSettings(storageLimitsHostTestPlatform{testSidecarPlatform: newTestSidecarPlatform(), api: api})
	settings.Clock = clock
	settings.Storage.Device.LimitsRefreshInterval = storageLimitsHostTestInterval
	settings.Session = DefaultSessionSettings()
	settings.Session.HolderCheckDelay = clock.soon
	running := newTestRunningSidecar(t, instance, &enrollment.networkId, settings)
	clock.awaitArmed(t, 1)
	running.CurrentStore()
	if mode, _ := running.sessionStoreSelection(); mode != "" {
		t.Fatalf("the store in use reads %q with no tier", mode)
	}
	if _, err := running.SessionJournal(); err != nil {
		t.Fatal(err)
	}
	if soon := clock.checksSoon(); soon != 1 {
		t.Fatalf("%d checks of the caps due soon with no store known, want 1", soon)
	}
	record, err := running.Record()
	if err != nil {
		t.Fatal(err)
	}
	world := newTestRecordBodyWorld()
	identity := running.Identity()
	world.writerId = identity.SidecarId
	world.auth.fuzzRecordAuth = &fuzzRecordAuth{
		pin:      &bridge.AuthPin{Version: 7, Chain: bytes.Repeat([]byte{0x07}, 32)},
		writerId: identity.SidecarId, logId: world.auth.logId, publicKey: identity.IdentityPublicKey,
	}
	world.streams.committed = make(chan *testRecordBodyPush, 8)
	record.Bind(world.streams, func() RecordAuthView { return world.auth })
	if err := record.PrepareDirectWrites(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := record.Writer().Append(testRecordBodyDraft(BlobOf(make([]byte, 2048)))); err != nil {
		t.Fatal(err)
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if header := <-world.streams.committed; len(header.entries) != 1 || len(header.bodies) != 0 {
		t.Fatalf("the header's push carried %d entries and %d bodies", len(header.entries), len(header.bodies))
	}
	world.checkHeld(t, record, 1)

	ctx, cancel := context.WithCancel(t.Context())
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		record.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-ended
	})
	return running, api, clock, world
}

// The tier's first answer names the hosted store: the text leaves, with no entry after it, no check and no read of the
// store by anyone.
func TestSessionTextLeavesOnceTheStoreIsKnown(t *testing.T) {
	running, api, clock, world := newTestStoreKnownWorld(t)
	api.setTier("pro")
	clock.release(t)
	select {
	case push := <-world.streams.committed:
		testRecordBodiesAlone(t, push, 1)
	case <-time.After(sidecarTestTimeout):
		mode, _ := running.sessionStoreSelection()
		t.Fatalf("the text stayed on the device with its store known as %q", mode)
	}
	record, err := running.Record()
	if err != nil {
		t.Fatal(err)
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.checkHeld(t, record, 0)
	if count := len(world.streams.committed); count != 0 {
		t.Fatalf("%d more pushes after the text's", count)
	}
}

// The caps were checked before the store was known, as a second after a start with no answer yet, and that check's answer
// is that nothing is known. The hosted store ends the hold all the same, by a check that is due soon instead of at the next
// interval.
func TestSessionTextLeavesThoughACheckRanBeforeTheStoreWasKnown(t *testing.T) {
	running, api, clock, world := newTestStoreKnownWorld(t)
	clock.runSoon()
	storage, err := running.SessionStorage()
	if err != nil {
		t.Fatal(err)
	}
	if state := storage.caps.State(); state == nil || !state.StatusUnavailable {
		t.Fatalf("a check with no store known found %+v", state)
	}
	api.setTier("pro")
	clock.release(t)
	clock.awaitArmed(t, 2)
	if soon := clock.checksSoon(); soon != 2 {
		t.Fatalf("%d checks of the caps due soon once the store is known, want 2", soon)
	}
	clock.runSoon()
	select {
	case push := <-world.streams.committed:
		testRecordBodiesAlone(t, push, 1)
	case <-time.After(sidecarTestTimeout):
		t.Fatalf("the text stayed on the device after a check that found %+v", storage.caps.State())
	}
}

// The tier's first answer names a store of the network's own that gives no status: the store is known and the text stays,
// for its room is not, and the check that asks for it is due soon instead of at the next interval.
func TestSessionTextStaysWhileTheKnownStoreHasNoRoom(t *testing.T) {
	running, api, clock, world := newTestStoreKnownWorld(t)
	api.setTier(storageTierCommunity)
	clock.release(t)
	clock.awaitArmed(t, 2)
	if mode, selection := running.sessionStoreSelection(); mode != StorageModeIsland || selection == 0 {
		t.Fatalf("the store in use reads %q, %d on Community", mode, selection)
	}
	// the store is known now and is another one than before, and either brings the check forward: the last one stands
	if !clock.dueAnew() {
		t.Fatalf("%d checks of the caps were armed for soon once the store is known, and not one alone is due that the start did not arm", clock.checksSoon())
	}
	record, err := running.Record()
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	world.checkHeld(t, record, 1)
	if count := len(world.streams.committed); count != 0 {
		t.Fatalf("%d pushes to a store whose room is not known", count)
	}
}
