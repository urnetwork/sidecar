//go:build !ios_extension && !sidecar_http

// An exit's silence over calls (oauth_egress_silence.go; DESIGN-COMPUTE §25.8's One exit row): a call ends within 20 s
// itself and so never waits a silent exit out, and what calls waited in vain replaces it.

package sidecar

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// An egress whose pinned exit opens no window, or whose lookups hear nothing, while the test says so. Each other lookup
// answers, and every dial after it fails.
type testServiceExitsSilent struct {
	// the exit a choice answers
	other Id
	asked chan struct{}
	// the windows this device may have open, which the pinned exit's waits for a place among; nil bounds none
	room *DeviceLimit

	stateLock sync.Mutex
	noWindow  bool
	noLookup  bool
}

func (self *testServiceExitsSilent) set(noWindow bool, noLookup bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.noWindow, self.noLookup = noWindow, noLookup
}

func (self *testServiceExitsSilent) get() (noWindow bool, noLookup bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.noWindow, self.noLookup
}

func (self *testServiceExitsSilent) silence(ctx context.Context) error {
	self.asked <- struct{}{}
	<-ctx.Done()
	return ctx.Err()
}

func (self *testServiceExitsSilent) Session(ctx context.Context, args *ServiceEgressDialArgs) (ServiceEgressDialSession, error) {
	if args.ClientId == nil {
		return &testServiceExitWindow{exits: self, exit: self.other, answers: true}, nil
	}
	if self.room != nil {
		call, _ := ctx.Value(deviceCallContextKey{}).(*DeviceCall)
		place, err := self.room.takeWindow(ctx, call)
		if err != nil {
			return nil, err
		}
		defer place.GiveBack()
	}
	if noWindow, _ := self.get(); noWindow {
		return nil, self.silence(ctx)
	}
	return &testServiceExitWindow{exits: self, exit: *args.ClientId}, nil
}

type testServiceExitWindow struct {
	exits   *testServiceExitsSilent
	exit    Id
	answers bool
}

func (self *testServiceExitWindow) Exit() (Id, string) { return self.exit, "" }

func (self *testServiceExitWindow) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if _, noLookup := self.exits.get(); noLookup && !self.answers {
		return nil, self.exits.silence(ctx)
	}
	return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
}

func (self *testServiceExitWindow) DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error) {
	return nil, errors.New("planted: nothing listens")
}

func (self *testServiceExitWindow) Close() error { return nil }

// Calls that end before the exit's 20 s are over add up, whether its window or its lookup is silent: the next call gives
// it ten seconds more, then writes the next exit before leaving by it. An answer in between starts the count anew, so an
// exit that only paused is kept.
func TestServiceEgressSilenceAddsUpOverCalls(t *testing.T) {
	for _, windows := range []bool{true, false} {
		clock := newHarnessTestClock()
		exits := &testServiceExitsSilent{other: testConfigId("the other exit"), asked: make(chan struct{}, 1)}
		egress, err := NewServiceEgress(&ServiceEgressArgs{Dialer: exits, Clock: clock})
		if err != nil {
			t.Fatal(err)
		}
		var recordLock sync.Mutex
		first := &ServiceExit{ClientId: testConfigId("the kept exit"), ChosenMs: clock.Now().UnixMilli()}
		record := first
		kept := func() *ServiceExit {
			recordLock.Lock()
			defer recordLock.Unlock()
			return record
		}
		// a call in a session of its own, as a service call makes it. A silent exit is waited on for waits, at whose end the
		// caller ends the call where cut says so
		call := func(waits time.Duration, cut bool) error {
			t.Helper()
			session, err := egress.Session(&ServiceEgressSessionArgs{
				Policy: &ComputeRoutePolicy{Enabled: true, Egress: AclComputeEgressAuto},
				Route:  &ServiceRoute{Exit: kept()},
				Hosts:  []*ServiceEgressHost{{Name: "api.service.example", Port: 443}},
				KeepExit: func(ctx context.Context, previous *ServiceExit, next *ServiceExit) (*ServiceExit, error) {
					recordLock.Lock()
					defer recordLock.Unlock()
					record = next
					return next, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer session.Close()
			ctx, end := context.WithCancel(t.Context())
			defer end()
			request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.service.example/v1/items", nil)
			if err != nil {
				t.Fatal(err)
			}
			answers := make(chan error, 1)
			go func() {
				response, err := session.Do(request)
				if err == nil {
					response.Body.Close()
				}
				answers <- err
			}()
			if 0 < waits {
				<-exits.asked
				clock.Advance(waits)
			}
			if cut {
				end()
			}
			return <-answers
		}
		left := func(what string, want time.Duration) {
			t.Helper()
			// the dial goes on without its request until the session's end reaches it
			awaitTestState(t, what, func() bool { return egress.silences.left(first.ClientId) == want })
			if exit := kept(); !exit.same(first) {
				t.Fatalf("windows %t: %s: the record keeps %+v", windows, what, exit)
			}
		}

		exits.set(windows, !windows)
		if err := call(4*time.Second, true); ServiceErrorCodeOf(err) != ServiceCodeTimeout {
			t.Fatalf("windows %t: a call that ended while its exit was silent: %v", windows, err)
		}
		left("four seconds of silence", 16*time.Second)
		exits.set(false, false)
		if err := call(0, false); ServiceErrorCodeOf(err) != ServiceCodeUnreachable {
			t.Fatalf("windows %t: a call through the exit that answers again: %v", windows, err)
		}
		left("an answer", 20*time.Second)

		exits.set(windows, !windows)
		call(17*time.Second, true)
		left("17 seconds of silence", 10*time.Second)
		if err := call(10*time.Second, false); ServiceErrorCodeOf(err) != ServiceCodeUnreachable {
			t.Fatalf("windows %t: the call that replaced the exit: %v", windows, err)
		}
		if exit := kept(); exit.ClientId != exits.other || len(exit.Changes) != 1 || exit.Changes[0].Reason != ServiceExitReasonUnanswered {
			t.Fatalf("windows %t: the record keeps %+v", windows, exit)
		}
		if egress.silences.left(first.ClientId) != 20*time.Second {
			t.Errorf("windows %t: the exit no record keeps is still counted", windows)
		}
	}
}

// The time a call waits for a free window of this device's own is none of its exit's silence, and an exit that so had less
// than its time is not failed: the call ends without an answer, and only a later one that gave the exit the rest of its
// time replaces it. A call that got no window says nothing of the exit.
func TestServiceEgressWindowWaitIsNoSilence(t *testing.T) {
	clock := newHarnessTestClock()
	room := NewDeviceLimit(&DeviceLimitArgs{On: "one window at once", MaxCount: 1, Clock: clock})
	exits := &testServiceExitsSilent{other: testConfigId("the other exit"), asked: make(chan struct{}, 1), room: room}
	exits.set(true, false)
	settings := DefaultServiceEgressSettings()
	settings.ExitAnswerAgainTimeout = time.Second
	egress, err := NewServiceEgress(&ServiceEgressArgs{Settings: settings, Dialer: exits, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	var recordLock sync.Mutex
	first := &ServiceExit{ClientId: testConfigId("the kept exit"), ChosenMs: clock.Now().UnixMilli()}
	record := first
	kept := func() *ServiceExit {
		recordLock.Lock()
		defer recordLock.Unlock()
		return record
	}
	call := func() <-chan error {
		t.Helper()
		session, err := egress.Session(&ServiceEgressSessionArgs{
			Policy: &ComputeRoutePolicy{Enabled: true, Egress: AclComputeEgressAuto},
			Route:  &ServiceRoute{Exit: kept()},
			Hosts:  []*ServiceEgressHost{{Name: "api.service.example", Port: 443}},
			KeepExit: func(ctx context.Context, previous *ServiceExit, next *ServiceExit) (*ServiceExit, error) {
				recordLock.Lock()
				defer recordLock.Unlock()
				record = next
				return next, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://api.service.example/v1/items", nil)
		if err != nil {
			t.Fatal(err)
		}
		answers := make(chan error, 1)
		go func() {
			defer session.Close()
			response, err := session.Do(request)
			if err == nil {
				response.Body.Close()
			}
			answers <- err
		}()
		return answers
	}
	// another call has the only window
	taken := func() *DevicePlace {
		t.Helper()
		place, err := room.Take(t.Context(), newDeviceCall(&DeviceCallArgs{Timeout: settings.ExitAnswerTimeout, Clock: clock}))
		if err != nil {
			t.Fatal(err)
		}
		return place
	}
	left := func(what string, want time.Duration) {
		t.Helper()
		if left := egress.silences.left(first.ClientId); left != want {
			t.Fatalf("%s: the exit has %s left, want %s", what, left, want)
		}
		if exit := kept(); !exit.same(first) {
			t.Fatalf("%s: the record keeps %+v", what, exit)
		}
	}

	place := taken()
	answers := call()
	awaitTestState(t, "the call that waits for a window", func() bool { return room.WaiterCount() == 1 })
	clock.Advance(settings.ExitAnswerTimeout / 2)
	if err := <-answers; ServiceErrorCodeOf(err) != ServiceCodeRateLimited {
		t.Fatalf("a call that got no window: %v", err)
	}
	place.GiveBack()
	left("no window", settings.ExitAnswerTimeout)

	place = taken()
	answers = call()
	awaitTestState(t, "the next call that waits for a window", func() bool { return room.WaiterCount() == 1 })
	clock.Advance(6 * time.Second)
	place.GiveBack()
	<-exits.asked
	clock.Advance(settings.ExitAnswerTimeout - 6*time.Second)
	if err := <-answers; ServiceErrorCodeOf(err) != ServiceCodeTimeout {
		t.Fatalf("a call that waited for its window and then for its exit: %v", err)
	}
	left("six seconds without a window, then silence", 6*time.Second)

	answers = call()
	<-exits.asked
	clock.Advance(6 * time.Second)
	if err := <-answers; ServiceErrorCodeOf(err) != ServiceCodeUnreachable {
		t.Fatalf("the call that replaced the exit: %v", err)
	}
	if exit := kept(); exit.ClientId != exits.other || len(exit.Changes) != 1 || exit.Changes[0].Reason != ServiceExitReasonUnanswered {
		t.Fatalf("the record keeps %+v", exit)
	}
}

// Calls that wait on one exit at once count the time once, and one exit's silence is not another's.
func TestServiceExitSilencesCountTimeOnce(t *testing.T) {
	settings := DefaultServiceEgressSettings()
	settings.ExitAnswerAgainTimeout = time.Second
	silences := newServiceExitSilences(settings)
	exit, other := testConfigId("one exit"), testConfigId("another exit")
	start := time.Date(2026, time.November, 24, 12, 0, 0, 0, time.UTC)
	at := func(seconds int) time.Time { return start.Add(time.Duration(seconds) * time.Second) }
	for _, wait := range []struct{ began, ended, left int }{
		{began: 0, ended: 6, left: 14},
		{began: 2, ended: 8, left: 12},
		{began: 3, ended: 7, left: 12},
		{began: 60, ended: 65, left: 7},
		{began: 70, ended: 90, left: 1},
	} {
		silences.add(exit, at(wait.began), at(wait.ended))
		if left := silences.left(exit); left != time.Duration(wait.left)*time.Second {
			t.Errorf("after a wait from %d to %d s the exit has %s left, want %d s", wait.began, wait.ended, left, wait.left)
		}
	}
	if left := silences.left(other); left != settings.ExitAnswerTimeout {
		t.Errorf("an exit nothing waited on has %s left", left)
	}
}
