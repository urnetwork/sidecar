//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"encoding/json"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A clock that calls what is due on the goroutine that moves it, as a Clock may.
type goAppTestMovedClock struct {
	*tokenTestClock

	functionLock sync.Mutex
	functions    []func()
}

// See Clock: due at the next move, however far that goes.
func (self *goAppTestMovedClock) AfterFunc(timeout time.Duration, function func()) (stop func() bool) {
	self.functionLock.Lock()
	defer self.functionLock.Unlock()
	self.functions = append(self.functions, function)
	return func() bool { return false }
}

// Moves the clock and answers once everything due was called.
func (self *goAppTestMovedClock) move(by time.Duration) {
	self.Advance(by)
	self.functionLock.Lock()
	functions := self.functions
	self.functions = nil
	self.functionLock.Unlock()
	for _, function := range functions {
		function()
	}
}

// How a run is goes into the vault beside the clock and never on its goroutine, since a vault that is away is asked again
// by that very clock. One write at a time, so an old one that waited doesn't end up over a newer one.
func TestGoAppStatusIsWrittenBesideTheClock(t *testing.T) {
	world := newGoAppTestWorld(t)
	clock, deviceId, settings := &goAppTestMovedClock{tokenTestClock: world.clock}, NewId(), DefaultGoAppSettings()
	// what this device said before it closed, which the others are to hear the end of
	path := goAppStatusPath(deviceId, world.key)
	before, err := json.Marshal(&GoAppRunView{DeviceId: deviceId, State: GoAppStateRunning, FileSha256: "a hash", StartedAtMillis: 1, SeenAtMillis: 2})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.store.replace(t.Context(), path, "", before); err != nil {
		t.Fatal(err)
	}
	apps := newGoApps(t.Context(), &goAppsParts{clock: clock, log: NewNoopLogger(), settings: settings, store: world.store,
		thisDevice: func() (Id, string, error) { return deviceId, "laptop", nil }})
	t.Cleanup(apps.close)
	// the vault is away until back closes
	asking, back := atomic.Int64{}, make(chan struct{})
	world.store.setLoaded(func(string) {
		asking.Add(1)
		defer asking.Add(-1)
		<-back
	})
	giveBack := sync.OnceFunc(func() { close(back) })
	t.Cleanup(giveBack)
	move := func(what string) {
		t.Helper()
		moved := make(chan struct{})
		go func() {
			defer close(moved)
			clock.move(settings.StatusInterval)
		}()
		select {
		case <-moved:
		case <-time.After(testScaled(20 * time.Second)):
			t.Fatalf("%s holds up the clock", what)
		}
	}
	apps.runChanged(world.key)
	move("the first write")
	evsTestAwait(t, "the first write", func() bool { return asking.Load() == 1 })
	apps.runChanged(world.key)
	move("the second write")
	evsTestAwait(t, "the second write", func() bool {
		return asking.Load() == 2 || testIsParked("sync.Mutex.Lock", "(*GoApps).writeStatus(")
	})
	if count := asking.Load(); count != 1 {
		t.Errorf("%d writes of one run's state are under way", count)
	}
	giveBack()
	world.await("the run's end in the vault", func() bool {
		status := &GoAppRunView{}
		if _, err := loadGoAppFile(t.Context(), world.store, path, status); err != nil {
			t.Fatal(err)
		}
		return status.State == GoAppStateStopped && status.EndedAtMillis == 2
	})
}
