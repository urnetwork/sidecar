//go:build sidecar_testhooks

// The daemon's close joins every bridge component (urBridgeWire.close), the teardown race tip-check met in
// TestTunBringsUpABridgeOverEachNetworksFollower at sidecar 3ceefb0a: "TempDir RemoveAll cleanup: unlinkat
// .../bridge/<network id>: directory not empty". A test's end cancels the context its Sidecars run under, so each closes
// on its own goroutine, its leg taking every component off its list and closing each in turn, while the test's cleanup
// closes the daemon's bridges. The bridge's removal from the Sidecar then found the component gone from the list and
// returned at once, the leg's Close still waiting on the component, so the daemon's close returned while the component's
// last write to the device role's posture was in flight, and the next cleanup's RemoveAll met the file it was writing.
//
// Here, on the Net's barriers, the posture's store holds that write at its sync, and the network's Sidecar closes until
// a component listed before the bridge's is closed, so the leg has taken the bridge's off its list; only then does the
// daemon close. Before the fix its close returned with the write still held. Now it reaches its wait on the component,
// held there until the write is let go, and returns only once the write is done.

package main

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A component that says when the Sidecar's close reached it.
type testUrCloseProbe struct {
	closed    chan struct{}
	closeOnce sync.Once
}

func (self *testUrCloseProbe) Name() string { return "close-probe" }

func (self *testUrCloseProbe) Attach(env *sidecar.SidecarEnv) error { return nil }

func (self *testUrCloseProbe) Close() {
	self.closeOnce.Do(func() { close(self.closed) })
}

func TestDaemonCloseJoinsABridgeComponentItsSidecarClosedFirst(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	network := world.networks[0]
	running := world.host(network, nil)
	world.saveBlock(network, 80)
	world.standing(running, network)
	// listed before the bridge's component, so the Sidecar's close reaches it only once the leg has taken every
	// component off its list
	probe := &testUrCloseProbe{closed: make(chan struct{})}
	if _, err := running.AddComponent(probe); err != nil {
		t.Fatal(err)
	}
	built, err := world.bridges.bridgeNetwork(network.NetworkId(), running)
	if err != nil {
		t.Fatal(err)
	}
	world.awaitEnforcing(built)
	ctx, cancel := context.WithTimeout(world.ctx, urTestTimeout)
	defer cancel()
	barriers := world.net.Barriers()
	const writeSite = "posture_store.sync.before"
	joinSite := sidecartest.BarrierSite("bridge_wire.close.join.before", network.NetworkId().String())

	// a new base, which the follower follows to: the component hands the device role its entry, and the next write to
	// the posture's store, that entry's or one still to come of the state before, is held
	if err := barriers.Arm(writeSite, "", 0); err != nil {
		t.Fatal(err)
	}
	world.saveBlock(network, 81)
	world.standing(running, network)
	if err := barriers.AwaitHeld(ctx, writeSite, ""); err != nil {
		t.Fatal(err)
	}
	released := false
	releaseWrite := func() {
		if !released {
			released = true
			if err := barriers.Release(writeSite); err != nil {
				t.Error(err)
			}
		}
	}
	defer releaseWrite()
	heldIndex := slices.IndexFunc(barriers.Trace(), func(event *sidecartest.BarrierEvent) bool {
		return event.Kind == sidecartest.BarrierHeld && event.Name == writeSite
	})
	heldRecord := barriers.Trace()[heldIndex].Key

	// the Sidecar closes on its own goroutine, as at a test's end, and reaches the probe once its leg has taken the
	// bridge's component off its list, its Close of that component still to come and waiting on the held write
	running.Close()
	if err := barriers.AwaitChannel(ctx, "the Sidecar's close at its components", probe.closed); err != nil {
		t.Fatal(err)
	}
	if err := barriers.Arm(joinSite, "", 0); err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		world.bridges.close()
	}()
	joinHeld := make(chan struct{})
	go func() {
		if barriers.AwaitHeld(ctx, joinSite, "") == nil {
			close(joinHeld)
		}
	}()
	select {
	case <-closed:
		t.Fatal("the daemon's close returned while its bridge component's write to the posture's store was in flight")
	case <-joinHeld:
	case <-ctx.Done():
		t.Fatal("the daemon's close neither returned nor waited on its bridge component")
	}
	// the daemon's close waits on the component from here: the write may finish, and so may the close
	releaseWrite()
	if err := barriers.Release(joinSite); err != nil {
		t.Fatal(err)
	}
	select {
	case <-closed:
	case <-ctx.Done():
		t.Fatal("the daemon's close never returned once the write was let go")
	}
	written := slices.ContainsFunc(barriers.Trace(), func(event *sidecartest.BarrierEvent) bool {
		return event.Kind == sidecartest.BarrierPassed && event.Name == "posture_store.rename.after" && event.Key == heldRecord
	})
	if !written {
		t.Fatal("the daemon's close returned before the held write was done")
	}
}

// The close's wait as the trace records it: a write held, then the join reached, then the write done before the close
// returned, the trace's order the hooks' own; with no write in flight the join passes at once.
func TestDaemonCloseWaitsOnNothingWithNoWriteInFlight(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	network := world.networks[0]
	running := world.host(network, nil)
	world.saveBlock(network, 80)
	world.standing(running, network)
	built, err := world.bridges.bridgeNetwork(network.NetworkId(), running)
	if err != nil {
		t.Fatal(err)
	}
	world.awaitEnforcing(built)
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		world.bridges.close()
	}()
	select {
	case <-closed:
	case <-time.After(urTestTimeout):
		t.Fatal("the daemon's close never returned")
	}
	trace := world.net.Barriers().Trace()
	before := slices.IndexFunc(trace, func(event *sidecartest.BarrierEvent) bool { return event.Name == "bridge_wire.close.join.before" })
	after := slices.IndexFunc(trace, func(event *sidecartest.BarrierEvent) bool { return event.Name == "bridge_wire.close.join.after" })
	if before < 0 || after < before {
		t.Fatalf("the close's join at %d and %d of the trace", before, after)
	}
}
