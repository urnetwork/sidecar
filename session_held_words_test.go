//go:build !js && !ios_extension && !sidecar_http && !sidecar_page

// DESIGN-COMPUTE §24.10's caps row: a body held back while its header went leaves as soon as the hold lifts, however the
// hold, the push and the person's tab lie to one another. Each order here once left a chat's words in the browser alone
// until the next check, up to CapCheckInterval later (HOME-4).

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A writer's flush, answering how many pushes evs has seen so far.
func (self *testSessionWriter) flushed() int {
	self.t.Helper()
	if err := self.writer.Flush(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
	return len(self.streams.taken())
}

// Fails unless evs has pushCount pushes, the last of them of the bodies at counters alone, and the writer holds none.
func (self *testSessionWriter) requireBodiesOut(pushCount int, counters ...uint64) {
	self.t.Helper()
	pushes := self.streams.taken()
	if len(pushes) != pushCount {
		self.t.Fatalf("%d pushes, want %d", len(pushes), pushCount)
	}
	last := pushes[len(pushes)-1]
	if len(last.Entries) != 0 || len(last.Bodies) != len(counters) {
		self.t.Fatalf("the last push carries %d entries and %d bodies, want %d bodies alone", len(last.Entries), len(last.Bodies), len(counters))
	}
	for i, counter := range counters {
		if path, err := RecordBodyPath(counter); err != nil || last.Bodies[i].Path != path {
			self.t.Fatalf("body %d left at %s, want %s: %v", i, last.Bodies[i].Path, path, err)
		}
	}
	if held, err := self.writer.heldBodies(self.logId); err != nil || len(held) != 0 {
		self.t.Fatalf("still held %v: %v", held, err)
	}
	if count, err := self.writer.unsentBodyCount(); err != nil || count != 0 {
		self.t.Fatalf("%d bodies read unsent: %v", count, err)
	}
}

// The check that finds room runs while the push of the headers is out. It sees no held body, since a push's own are filed
// as held only once it commits, so it releases none.
func TestSessionBodiesHeldByAPushInFlightLeaveOnceThereIsRoom(t *testing.T) {
	session := newTestSessionWriter(t)
	held := true
	session.writer.holdBodies = func(Id) bool { return held }
	session.append(RecordKindSessionEntry, testSessionLayoutNode("asked"))
	session.append(RecordKindSessionEntry, testSessionLayoutNode("said"))
	if count, err := session.writer.unsentBodyCount(); err != nil || count != 2 {
		t.Fatalf("%d bodies read unsent before any push: %v", count, err)
	}
	session.streams.appended = func() {
		if bodies, err := session.writer.heldBodies(session.logId); held && (err != nil || len(bodies) != 0) {
			t.Errorf("the check sees %d held bodies during the push: %v", len(bodies), err)
		}
		held = false
	}
	session.flushed()
	session.requireBodiesOut(2, 1, 2)
}

// The headers' push commits and its answer is lost, and the tab goes. The next one sends the same push again, learns
// that it committed, and then sends the bodies, which only the journal held in between.
func TestSessionBodiesHeldByAPushWithNoAnswerLeaveAtTheNextTab(t *testing.T) {
	session := newTestSessionWriter(t)
	held := true
	session.writer.holdBodies = func(Id) bool { return held }
	session.append(RecordKindSessionEntry, testSessionLayoutNode("asked"))
	lost := errors.New("no answer")
	session.streams.answer = lost
	if err := session.writer.Flush(t.Context()); !errors.Is(err, lost) {
		t.Fatalf("the push whose answer is lost: %v", err)
	}
	if count, err := session.writer.unsentBodyCount(); err != nil || count != 1 {
		t.Fatalf("%d bodies read unsent after it: %v", count, err)
	}

	session.streams.answer = nil
	held = false
	session.writer = newRecordWriter(session.args)
	session.flushed()
	pushes := session.streams.taken()
	if len(pushes) != 3 || pushes[0].PushId != pushes[1].PushId || len(pushes[1].Bodies) != 0 {
		t.Fatalf("%d pushes, the second not the first again", len(pushes))
	}
	session.requireBodiesOut(3, 1)
}

// The old store refuses the push as moving, once with the headers and once with the bodies. Neither is lost: the same
// words go to the store in use next.
func TestSessionBodiesRefusedByAMovingStoreLeaveForTheNextOne(t *testing.T) {
	session := newTestSessionWriter(t)
	held := true
	session.writer.holdBodies = func(Id) bool { return held }
	moving := &EvsError{Code: protocol.EvsRefusalCode_EVS_REFUSAL_MOVING}
	session.append(RecordKindSessionEntry, testSessionLayoutNode("asked"))
	refused := func(what string) {
		t.Helper()
		before := len(session.streams.taken())
		session.streams.answer = moving
		if err := session.writer.Flush(t.Context()); err == nil {
			t.Fatalf("%s went into a moving store", what)
		}
		session.streams.answer = nil
		if count := len(session.streams.taken()); count != before+1 {
			t.Fatalf("%s made %d pushes", what, count-before)
		}
		if count, err := session.writer.unsentBodyCount(); err != nil || count != 1 {
			t.Fatalf("after %s %d bodies read unsent: %v", what, count, err)
		}
	}
	refused("the headers")
	if pushes := session.flushed(); pushes != 2 {
		t.Fatalf("%d pushes with the headers at the next store", pushes)
	}
	held = false
	session.writer.releaseBodies(session.logId)
	refused("the bodies")
	session.writer = newRecordWriter(session.args)
	session.flushed()
	session.requireBodiesOut(4, 1)
}

// One timer of a component's clock, fired by the test alone.
type testSessionTick struct {
	delay    time.Duration
	function func()
	stopped  bool
}

// A clock that stands still and keeps each wait for the test to run.
type testSessionTickClock struct {
	testRecordStillClock
	ticks []*testSessionTick
}

// Keeps the wait for the test to fire.
func (self *testSessionTickClock) AfterFunc(delay time.Duration, function func()) (stop func() bool) {
	tick := &testSessionTick{delay: delay, function: function}
	self.ticks = append(self.ticks, tick)
	return func() bool {
		armed := !tick.stopped
		tick.stopped = true
		return armed
	}
}

// The one timer armed now, which must be due in delay.
func (self *testSessionTickClock) next(t *testing.T, what string, delay time.Duration) *testSessionTick {
	t.Helper()
	armed := []*testSessionTick{}
	for _, tick := range self.ticks {
		if !tick.stopped {
			armed = append(armed, tick)
		}
	}
	if len(armed) != 1 || armed[0].delay != delay {
		t.Fatalf("%s: %d checks armed, the first %+v, want one in %s", what, len(armed), armed, delay)
	}
	return armed[0]
}

// Fires, once and for all.
func (self *testSessionTick) fire() {
	self.stopped = true
	self.function()
}

// One session component over a record whose store the test sets.
type testSessionHold struct {
	record    *SidecarRecord
	streams   *testRecordBodySink
	component *sidecarSession
	clock     *testSessionTickClock
	settings  *SessionSettings
	mode      StorageMode
	selection uint64
	status    *SessionStoreStatus
	statusErr error
	// closed as a status read begins that no holder answers; nil where they answer
	unanswered chan struct{}
	// a hosted store's limit, -1 for none, and what the network holds of it
	limit  int64
	stored int64
}

// That component over a record and store of its own.
func newTestSessionHold(t *testing.T) *testSessionHold {
	t.Helper()
	return newTestSessionHoldOn(t, newTestRecordBodyWorld(), testRecordStore(t))
}

// One start on store, which keeps what an earlier one left there.
func newTestSessionHoldOn(t *testing.T, world *testRecordBodyWorld, store SidecarStore) *testSessionHold {
	t.Helper()
	self := &testSessionHold{record: world.record(t, store), streams: world.streams, settings: DefaultSessionSettings(),
		clock: &testSessionTickClock{testRecordStillClock: testRecordStillClock{now: time.UnixMilli(1762387200000)}},
		mode:  StorageModeNetwork, selection: 1, limit: -1}
	caps, err := NewSessionCaps(&SessionCapsArgs{Record: self.record, Settings: self.settings, Clock: self.clock, Sources: &SessionCapSources{
		StorageLimit:  func(context.Context) (int64, error) { return self.limit, nil },
		NetworkStored: func(context.Context) (int64, bool, error) { return self.stored, true, nil },
		StoreStatus: func(ctx context.Context) (*SessionStoreStatus, error) {
			if self.mode == StorageModeHosted {
				return nil, nil
			}
			if self.unanswered != nil {
				close(self.unanswered)
				<-ctx.Done()
				return nil, ctx.Err()
			}
			if self.statusErr != nil {
				return nil, self.statusErr
			}
			status := *self.status
			status.StoreMode, status.selection = self.mode, self.selection
			return &status, nil
		},
		storeSelection: func() (StorageMode, uint64) { return self.mode, self.selection },
	}})
	if err != nil {
		t.Fatal(err)
	}
	storage, err := NewSessionStorage(&SessionStorageArgs{Record: self.record, Caps: caps, Settings: self.settings})
	if err != nil {
		t.Fatal(err)
	}
	self.component = &sidecarSession{sidecar: newTestSidecar(t), caps: caps, storage: storage}
	return self
}

// Arms the component's next tick.
func (self *testSessionHold) arm() {
	self.component.stateLock.Lock()
	defer self.component.stateLock.Unlock()
	self.component.armTickWithLock(self.clock, self.settings)
}

// Says one thing and flushes, answering how many of its bodies left.
func (self *testSessionHold) say(t *testing.T, text string) int {
	t.Helper()
	if _, err := self.record.Writer().Append(testRecordBodyDraft(BlobOf([]byte(text)))); err != nil {
		t.Fatal(err)
	}
	return self.left(t)
}

// How many bodies evs has after a flush.
func (self *testSessionHold) left(t *testing.T) int {
	t.Helper()
	if err := self.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, push := range self.streams.pushes {
		count += len(push.bodies)
	}
	return count
}

// The first check a second after a tab opens may find the holder away, its store still counting or the network's tier not
// read. The next comes two seconds later, then four, never waiting a whole CapCheckInterval while history waits for it.
func TestSessionHoldIsCheckedSoonAgainUntilTheStoreIsRead(t *testing.T) {
	hold := newTestSessionHold(t)
	hold.statusErr = errors.New("the holder starts")
	hold.arm()
	if left := hold.say(t, "asked"); left != 0 {
		t.Fatalf("%d bodies left for a store nobody has read", left)
	}
	delay := hold.settings.HolderCheckDelay
	for range 4 {
		hold.clock.next(t, "with the store unread", delay).fire()
		delay *= 2
	}
	hold.statusErr, hold.status = nil, &SessionStoreStatus{HolderId: Id{1}, DiskBytes: 1024 * 1024 * 1024 * 1024, FreeBytes: 512 * 1024 * 1024 * 1024}
	hold.clock.next(t, "with the holder back", delay).fire()
	if left := hold.left(t); left != 1 {
		t.Fatalf("%d bodies left once the store was read", left)
	}
	hold.clock.next(t, "with the store read", hold.settings.CapCheckInterval)

	// an outage never pushes the checks past the ordinary interval
	hold.statusErr = errors.New("the holder is gone")
	for range 12 {
		for _, tick := range hold.clock.ticks {
			if !tick.stopped {
				if hold.settings.CapCheckInterval < tick.delay {
					t.Fatalf("a check waits %s", tick.delay)
				}
				tick.fire()
				break
			}
		}
	}
	hold.clock.next(t, "in a long outage", hold.settings.CapCheckInterval)
}

// The person shuts the tab before any check found room, and the store moves meanwhile. The next tab, on a hosted store
// whose own first check is CapCheckInterval away, checks soon since it finds her words, and they leave with nothing new
// said; or, past the hosted store's cap, they go on waiting, and the page can say how many.
func TestSessionBodiesHeldByAClosedTabLeaveAtTheNextOne(t *testing.T) {
	world, store := newTestRecordBodyWorld(), testRecordStore(t)
	closed := newTestSessionHoldOn(t, world, store)
	closed.statusErr = errors.New("the holder starts")
	closed.arm()
	if left := closed.say(t, "asked"); left != 0 {
		t.Fatalf("%d bodies left for a store nobody has read", left)
	}

	full := newTestSessionHoldOn(t, world, store)
	full.mode, full.limit, full.stored = StorageModeHosted, 1000, 1000
	full.arm()
	full.clock.next(t, "in a tab that finds words held back", full.settings.HolderCheckDelay).fire()
	if left := full.left(t); left != 0 {
		t.Fatalf("%d bodies left past the cap", left)
	}
	if count, err := full.record.UnsentBodyCount(); err != nil || count != 1 {
		t.Fatalf("%d bodies read unsent past the cap: %v", count, err)
	}
	full.clock.next(t, "past the cap", full.settings.CapCheckInterval)

	next := newTestSessionHoldOn(t, world, store)
	next.mode = StorageModeHosted
	next.arm()
	next.clock.next(t, "in the next tab", next.settings.HolderCheckDelay).fire()
	if left := next.left(t); left != 1 {
		t.Fatalf("%d bodies left after the next tab's check", left)
	}
	if count, err := next.record.UnsentBodyCount(); err != nil || count != 0 {
		t.Fatalf("%d bodies read unsent once they are out: %v", count, err)
	}

	// with nothing held back a hosted store's first check waits as before
	idle := newTestSessionHoldOn(t, world, store)
	idle.mode = StorageModeHosted
	idle.arm()
	idle.clock.next(t, "in a tab that finds nothing", idle.settings.CapCheckInterval)
}

// A tab opened before the move goes on after it. What the last check read is of the store that left, so what is said now
// waits, and the change of store brings the check that lets it go.
func TestSessionHoldIsCheckedAsTheStoreChangesUnderAnOpenTab(t *testing.T) {
	hold := newTestSessionHold(t)
	hold.status = &SessionStoreStatus{HolderId: Id{1}, DiskBytes: 1024 * 1024 * 1024 * 1024, FreeBytes: 512 * 1024 * 1024 * 1024}
	hold.arm()
	hold.clock.next(t, "at the start", hold.settings.HolderCheckDelay).fire()
	if left := hold.say(t, "before the move"); left != 1 {
		t.Fatalf("%d bodies left before the move", left)
	}
	hold.clock.next(t, "before the move", hold.settings.CapCheckInterval)

	hold.mode, hold.selection = StorageModeHosted, 2
	hold.component.storeChanged(hold.clock, hold.settings)
	if left := hold.say(t, "after the move"); left != 1 {
		t.Fatalf("%d bodies left on the old store's reading", left)
	}
	if count, err := hold.record.UnsentBodyCount(); err != nil || count != 1 {
		t.Fatalf("%d bodies read unsent: %v", count, err)
	}
	hold.clock.next(t, "after the move", hold.settings.HolderCheckDelay).fire()
	if left := hold.left(t); left != 2 {
		t.Fatalf("%d bodies left after the move's check", left)
	}
	hold.clock.next(t, "with the plan's storage read", hold.settings.CapCheckInterval)
}

// She opens ur.io right after the move, while the browser still names the NAS's store: its first check asks a holder that
// answers no more, which a request waits RequestTimeout for. As the store changes that check ends, and the next reads the
// new store HolderCheckDelay later, so that the words an earlier tab held back leave.
func TestSessionHoldEndsACheckOfTheStoreThatWasLeft(t *testing.T) {
	world, store := newTestRecordBodyWorld(), testRecordStore(t)
	closed := newTestSessionHoldOn(t, world, store)
	closed.statusErr = errors.New("the holder starts")
	closed.arm()
	if left := closed.say(t, "asked"); left != 0 {
		t.Fatalf("%d bodies left for a store nobody has read", left)
	}

	next := newTestSessionHoldOn(t, world, store)
	next.unanswered = make(chan struct{})
	next.arm()
	check := next.clock.next(t, "in the next tab", next.settings.HolderCheckDelay)
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		check.fire()
	}()
	<-next.unanswered
	next.mode, next.selection = StorageModeHosted, 2
	next.component.storeChanged(next.clock, next.settings)
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("the check of the store that was left goes on after the change")
	}
	next.clock.next(t, "after the change", next.settings.HolderCheckDelay).fire()
	if left := next.left(t); left != 1 {
		t.Fatalf("%d bodies left once the new store is read", left)
	}
}

// The component that a Sidecar builds hears of its own store's changes: the checks that had grown apart while no holder
// answered begin again shortly after the change, and end with the component.
func TestSessionHoldIsCheckedSoonOnceTheSidecarsStoreChanged(t *testing.T) {
	host, _, _ := testPinSession(t, evsTestId("vault"))
	clock := &testSessionTickClock{testRecordStillClock: testRecordStillClock{now: time.UnixMilli(1762387200000)}}
	settings := DefaultSessionSettings()
	host.settings.Clock, host.settings.Session = clock, settings
	component := &sidecarSession{sidecar: host}
	t.Cleanup(component.close)
	func() {
		component.stateLock.Lock()
		defer component.stateLock.Unlock()
		if err := component.buildWithLock(); err != nil {
			t.Fatal(err)
		}
	}()
	changed := func() {
		tracker := host.storeTracker()
		tracker.stateLock.Lock()
		listeners := slices.Clone(tracker.listeners)
		tracker.stateLock.Unlock()
		for _, entry := range listeners {
			entry.listener(nil)
		}
	}
	clock.next(t, "at the start", settings.HolderCheckDelay).fire()
	clock.next(t, "with the store unread", 2*settings.HolderCheckDelay).fire()
	clock.next(t, "with the store unread again", 4*settings.HolderCheckDelay)
	changed()
	clock.next(t, "once the store changed", settings.HolderCheckDelay)

	component.close()
	changed()
	for _, tick := range clock.ticks {
		if !tick.stopped {
			t.Fatalf("a closed component checks its caps in %s", tick.delay)
		}
	}
}
