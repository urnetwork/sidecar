//go:build !ios_extension && !sidecar_http && !js

package sidecar

// §5.4's storage event (storage_status.go) on a fake clock: the state is assembled from the registered sources in
// order; a change raises one event at once; a change of Queued alone raises at most one a StatusEventInterval,
// carrying the count as it is when raised; another change overtakes the one waiting; nothing moved raises nothing.

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A clock a test moves by hand, firing what AfterFunc armed once it is due.
type testStorageClock struct {
	stateLock sync.Mutex
	now       time.Time
	armed     []*testStorageClockCall
}

type testStorageClockCall struct {
	at       time.Time
	function func()
	stopped  bool
}

func (self *testStorageClock) Now() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.now
}

func (self *testStorageClock) After(timeout time.Duration) <-chan time.Time {
	fired := make(chan time.Time, 1)
	self.AfterFunc(timeout, func() { fired <- self.Now() })
	return fired
}

func (self *testStorageClock) AfterFunc(timeout time.Duration, function func()) func() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	call := &testStorageClockCall{at: self.now.Add(timeout), function: function}
	self.armed = append(self.armed, call)
	return func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		stopped := !call.stopped
		call.stopped = true
		return stopped
	}
}

// How many calls wait.
func (self *testStorageClock) waiting() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	count := 0
	for _, call := range self.armed {
		if !call.stopped {
			count += 1
		}
	}
	return count
}

// A restored store's lock-down is none of the state's fields, so its end is told though the state is the one told last, and a
// change after it is told as before.
func TestStorageEventAtTheEndOfARestoresLockDown(t *testing.T) {
	sidecar := newTestStorageStatusSidecar(t, &testStorageClock{now: time.Unix(1_800_000_000, 0)})
	events := recordStorageEvents(sidecar)
	sidecar.StorageChanged()
	sidecar.StorageChanged()
	if list := events.list(); len(list) != 1 {
		t.Fatalf("an unchanged state raised %d events", len(list))
	}
	sidecar.tellStorageAloneEnded()
	if list := events.list(); len(list) != 2 || !storageStatesEqual(list[0], list[1]) {
		t.Fatalf("the lock-down's end: %+v", list)
	}
	sidecar.StorageChanged()
	if list := events.list(); len(list) != 2 {
		t.Fatalf("an unchanged state after it raised %d events", len(list))
	}
}

// Moves the clock by, running each call now due on this goroutine.
func (self *testStorageClock) advance(by time.Duration) {
	self.stateLock.Lock()
	self.now = self.now.Add(by)
	due := []func(){}
	for _, call := range self.armed {
		if !call.stopped && !call.at.After(self.now) {
			call.stopped = true
			due = append(due, call.function)
		}
	}
	self.stateLock.Unlock()
	for _, function := range due {
		function()
	}
}

// A base Sidecar on clock, Community's limits answered, enrolled with an identity.
func newTestStorageStatusSidecar(t *testing.T, clock Clock) *Sidecar {
	t.Helper()
	settings := validSidecarSettings()
	settings.Log = NewNoopLogger()
	settings.Clock = clock
	sidecar := newSidecarBase(nil, settings)
	sidecar.setIdentity(nil, &SidecarIdentity{SidecarId: NewId()})
	sidecar.storage.limits.limits = &QuotaLimits{Tier: storageTierCommunity}
	return sidecar
}

// The storage events raised so far.
type testStorageEvents struct {
	stateLock sync.Mutex
	events    []*SidecarStorageState
}

func recordStorageEvents(sidecar *Sidecar) *testStorageEvents {
	recorded := &testStorageEvents{}
	sidecar.AddEventCallback(func(event SidecarEvent) {
		if event.Kind != SidecarEventStorage {
			return
		}
		recorded.stateLock.Lock()
		defer recorded.stateLock.Unlock()
		recorded.events = append(recorded.events, event.Storage)
	})
	return recorded
}

func (self *testStorageEvents) list() []*SidecarStorageState {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]*SidecarStorageState{}, self.events...)
}

func TestStorageStatusAssemblesSourcesInOrder(t *testing.T) {
	sidecar := newTestStorageStatusSidecar(t, &testStorageClock{now: time.Unix(1_800_000_000, 0)})
	sidecar.RegisterStorageStatusSource("service", func(state *SidecarStorageState) {
		state.StoreBytes, state.CapBytes = 10, 20
	})
	remove := sidecar.RegisterStorageStatusSource("cache", func(state *SidecarStorageState) {
		state.CapBytes = 30
		state.CacheBytes = 40
	})
	state := sidecar.StorageStatus()
	if state.Mode != "island" || !state.HolderThis || state.StoreBytes != 10 || state.CapBytes != 30 || state.CacheBytes != 40 {
		t.Fatalf("state %+v", state)
	}
	remove()
	if state := sidecar.StorageStatus(); state.CapBytes != 20 || state.CacheBytes != 0 {
		t.Fatalf("after removal %+v", state)
	}
	// Pro and Team read hosted whatever a source says of a holder
	sidecar.storage.limits.limits = &QuotaLimits{Tier: "pro"}
	if state := sidecar.StorageStatus(); state.Mode != "hosted" || state.HolderId != nil || state.HolderThis {
		t.Fatalf("pro %+v", state)
	}
}

func TestStorageEventsCoalesceTheQueueCount(t *testing.T) {
	clock := &testStorageClock{now: time.Unix(1_800_000_000, 0)}
	sidecar := newTestStorageStatusSidecar(t, clock)
	interval := sidecar.storageStatusEventInterval()
	events := recordStorageEvents(sidecar)
	var sourceLock sync.Mutex
	queued, storeBytes := 0, int64(0)
	sidecar.RegisterStorageStatusSource("queue", func(state *SidecarStorageState) {
		sourceLock.Lock()
		defer sourceLock.Unlock()
		state.Queued = queued
		state.StoreBytes = storeBytes
	})
	set := func(nextQueued int, nextStoreBytes int64) {
		sourceLock.Lock()
		queued, storeBytes = nextQueued, nextStoreBytes
		sourceLock.Unlock()
		sidecar.StorageChanged()
	}

	sidecar.StorageChanged()
	if list := events.list(); len(list) != 1 || list[0].Mode != "island" {
		t.Fatalf("the first change: %+v", list)
	}
	// nothing moved: nothing raised
	sidecar.StorageChanged()
	if len(events.list()) != 1 {
		t.Fatal("an unchanged state raised an event")
	}
	// the queue count alone, three times inside the interval: one event at its end with the newest count
	set(1, 0)
	set(2, 0)
	set(3, 0)
	if len(events.list()) != 1 || clock.waiting() != 1 {
		t.Fatalf("queue changes raised %d events, %d waiting", len(events.list()), clock.waiting())
	}
	clock.advance(interval - time.Millisecond)
	if len(events.list()) != 1 {
		t.Fatal("raised before the interval's end")
	}
	clock.advance(time.Millisecond)
	if list := events.list(); len(list) != 2 || list[1].Queued != 3 {
		t.Fatalf("at the interval's end: %+v", list)
	}

	// a queue change waits; another change raises at once, carrying the count, and the wait is dropped
	set(4, 0)
	if len(events.list()) != 2 || clock.waiting() != 1 {
		t.Fatal("the queue change did not wait")
	}
	set(4, 100)
	if list := events.list(); len(list) != 3 || list[2].Queued != 4 || list[2].StoreBytes != 100 || clock.waiting() != 0 {
		t.Fatalf("another change: %+v, %d waiting", list, clock.waiting())
	}
	clock.advance(interval)
	if len(events.list()) != 3 {
		t.Fatal("the dropped wait raised an event")
	}
	// a queue change after the interval has passed raises at once
	set(5, 100)
	if list := events.list(); len(list) != 4 || list[3].Queued != 5 {
		t.Fatalf("after the interval: %+v", list)
	}
}

// "Storage full on" names the device whose own store is full: this one, where a Community network keeps its storage. The
// status has its name while there is room too (DESIGN.md §5.4's Holder: "island: this device's").
func TestAFullStoreOfThisDeviceHasItsName(t *testing.T) {
	net := newTestBridgeCompileNet(t)
	net.namesFile = testConfigMarshal(t, &protocol.ConfigNameTable{Names: []*protocol.ConfigName{
		{SidecarId: net.host.sidecarId.Bytes(), Name: "studio"},
	}})
	client := &ConfigClient{}
	client.configLog.Store(net.log)
	base := net.log.State().Base()
	held := configClientLocalHead{version: base.GetConfigVersion(), head: net.view().Head()}
	copy(held.chain[:], base.GetConfigHeadSha256())
	client.localHead.Store(&held)
	device := newTestStorageStatusSidecar(t, &testStorageClock{now: time.Unix(1_800_000_000, 0)})
	device.setIdentity(nil, &SidecarIdentity{SidecarId: net.host.sidecarId})
	device.authorities.authority = &ConfigAuthority{client: client}
	full := false
	device.RegisterStorageStatusSource("service", func(state *SidecarStorageState) { state.Full = full })
	if state := device.StorageStatus(); state.Mode != string(StorageModeIsland) || !state.HolderThis || state.Holder != "studio" || state.Full {
		t.Fatalf("a store with room is shown as %+v", state)
	}
	full = true
	if state := device.StorageStatus(); state.Holder != "studio" || !state.Full {
		t.Fatalf("a full store is on %q", state.Holder)
	}
}

// Who follows a move reads the record's end while its job still closes the stores, and waits for the event that says the
// job is over. It is raised though nothing of the state moved since the record's.
func TestStorageJobsEndRaisesAnEvent(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	sidecar := newTestStorageStatusSidecar(t, &testStorageClock{now: time.Unix(1_800_000_000, 0)})
	raised := make(chan struct{}, 8)
	sidecar.AddEventCallback(func(event SidecarEvent) {
		if event.Kind == SidecarEventStorage {
			raised <- struct{}{}
		}
	})
	awaitRaised := func(what string) {
		t.Helper()
		select {
		case <-raised:
		case <-ctx.Done():
			t.Fatalf("%s raised no event", what)
		}
	}
	jobs := NewStorageMigrationJobs(ctx, nil)
	migration := &SidecarMigration{MigrationId: NewId(), State: SidecarMigrationDone}
	closed := make(chan struct{})
	if _, err := jobs.run(sidecar, newStorageMigrateDriverTestEngine(t), migration, func(context.Context) (*SidecarMigration, error) {
		sidecar.StorageChanged()
		<-closed
		return migration, nil
	}); err != nil {
		t.Fatal(err)
	}
	awaitRaised("the record's end")
	if !jobs.state(sidecar, migration).Running {
		t.Fatal("the job is over before its stores closed")
	}
	close(closed)
	awaitRaised("the job's end")
	if jobs.state(sidecar, migration).Running {
		t.Error("the job runs on past the event of its end")
	}
}
