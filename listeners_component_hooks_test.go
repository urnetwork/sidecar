//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// Under the tag, the barriers around a host's binding (listeners_component.bind.before and .after, keyed by the device's
// sidecar) hold a Bind on either side of the instant readers find it. Past .after the binding is whole whatever the Bind
// has still to do: every reader is answered from its publisher, its poll and its watch, and the component's close ends
// all three. At .before nothing of the host has started, so one that another host's bind or the close overtakes there is
// refused and left as it came. tip-check caught a reader finding a binding with no publisher yet at sidecar a6b43659.

package sidecar_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// What a Bind answered.
type testListenersBindAnswer struct {
	unbind func()
	err    error
}

// A Bind held at a barrier.
type testListenersHeldBind struct {
	host   *testListenersBindHost
	answer chan *testListenersBindAnswer
	// lets the Bind go on, once
	release func()
}

// Binds a host of world on a goroutine of its own and waits until it is held at barrier, where it stays until release;
// every other arrival passes. The test's end lets it go.
func (self *testListenersBindWorld) holdBind(barrier string) *testListenersHeldBind {
	t := self.t
	t.Helper()
	reached, proceed := make(chan struct{}), make(chan struct{})
	var held atomic.Bool
	sidecar.SetTestHooks(&sidecar.TestHooks{Barrier: func(name string, key string) {
		if name == barrier && key == self.sidecarId.String() && held.CompareAndSwap(false, true) {
			close(reached)
			<-proceed
		}
	}})
	bind := &testListenersHeldBind{
		host:    self.newHost(),
		answer:  make(chan *testListenersBindAnswer, 1),
		release: sync.OnceFunc(func() { close(proceed) }),
	}
	t.Cleanup(func() {
		sidecar.SetTestHooks(nil)
		bind.release()
	})
	go func() {
		unbind, err := self.component.Bind(bind.host.host)
		bind.answer <- &testListenersBindAnswer{unbind: unbind, err: err}
	}()
	select {
	case <-reached:
	case <-time.After(sidecar.ScaledForTest(30 * time.Second)):
		t.Fatalf("no bind reached %s", barrier)
	}
	return bind
}

// Lets the Bind go on, and answers what it did.
func (self *testListenersHeldBind) finish(t *testing.T) *testListenersBindAnswer {
	t.Helper()
	self.release()
	select {
	case answer := <-self.answer:
		return answer
	case <-time.After(sidecar.ScaledForTest(30 * time.Second)):
		t.Fatal("the bind did not answer")
		return nil
	}
}

// Every reader of a binding that Bind has published and not yet answered finds it whole: its publisher builds the list
// and holds the hook's set, its poll dumps for a live ask, its watch takes the person's confirmation to the address's
// claim, its labels take the person's acts, and the viewer reads this device's own entries and overlay from it.
func TestListenersComponentBindingIsWholeOnceAReaderFindsIt(t *testing.T) {
	world := newTestListenersBindWorld(t)
	bind := world.holdBind("listeners_component.bind.after")
	ctx, cancel := context.WithTimeout(context.Background(), sidecar.ScaledForTest(30*time.Second))
	defer cancel()
	component, host := world.component, bind.host
	tcp := protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP

	// the publisher
	if set := component.ListedSet(); set == nil || len(set.Entries) != 0 {
		t.Fatalf("the hook's set before any write landed: %v", set)
	}
	if status := component.Status(); !status.Bound || !status.ListsSockets || status.ListedCount != 0 {
		t.Fatalf("the status: %+v", status)
	}
	if counts := component.PublishCounts(); counts == nil || counts.FailedWrites != 0 || counts.FailedHookCalls != 0 {
		t.Fatalf("the counts: %+v", counts)
	}
	component.Changed()
	component.HideSetChanged(false)
	if err := component.SyncForTest(ctx); err != nil {
		t.Fatalf("the publisher's builds: %v", err)
	}

	// the poll: its first dump comes, and past its least interval a live ask's does at once
	firstDump := func() {
		select {
		case <-host.discoverer.dumped:
		case <-ctx.Done():
			t.Fatal("the poll made no dump")
		}
	}
	firstDump()
	world.clock.Advance(world.settings.DumpMinInterval)
	list, err := component.DumpNow(ctx)
	if err != nil {
		t.Fatalf("a live ask's dump: %v", err)
	}
	if len(list.Own) != 1 || list.Own[0].GetPort() != 6379 {
		t.Fatalf("a live ask's own view: %v", list.Own)
	}

	// the labels are the host's
	if err := component.Hide(tcp, 8080); err != nil || !host.labels.HidesPort(tcp, 8080) {
		t.Fatalf("a hide: %v, at the host %t", err, host.labels.HidesPort(tcp, 8080))
	}
	if err := component.Unhide(sidecar.SidecarActConfirmed, false, tcp, 8080); err != nil || host.labels.HidesPort(tcp, 8080) {
		t.Fatalf("an unhide: %v, at the host %t", err, host.labels.HidesPort(tcp, 8080))
	}
	if err := component.Label(sidecar.SidecarActConfirmed, false, tcp, 5432, &sidecar.ListenersLabel{Text: "database"}); err != nil {
		t.Fatalf("a label: %v", err)
	}
	if label, ok := host.labels.Label(tcp, 5432); !ok || label.Text != "database" {
		t.Fatalf("the host's label: %v", label)
	}
	if err := component.HideDevice(sidecar.SidecarActMcp, false, true); err != nil || !host.labels.HidesDevice() {
		t.Fatalf("the device's hide: %v, at the host %t", err, host.labels.HidesDevice())
	}
	if err := component.HideDevice(sidecar.SidecarActConfirmed, false, false); err != nil || host.labels.HidesDevice() {
		t.Fatalf("the device's unhide: %v, at the host %t", err, host.labels.HidesDevice())
	}

	// the watch
	if err := component.Confirm(sidecar.SidecarActConfirmed, false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-host.claimed:
	case <-ctx.Done():
		t.Fatal("the watch claimed no address")
	}

	// the viewer
	viewer, err := component.Viewer()
	if err != nil {
		t.Fatal(err)
	}
	view, err := viewer.List(ctx)
	if err != nil {
		t.Fatalf("the viewer's list: %v", err)
	}
	if len(view.Devices) != 1 || !view.Devices[0].Listed || len(view.Devices[0].Entries) == 0 || host.overlayCount.Load() == 0 {
		t.Fatalf("the viewer's list: %+v, the overlay read %d times", view.Devices, host.overlayCount.Load())
	}
	world.clock.Advance(world.settings.DumpMinInterval)
	if err := viewer.Refresh(ctx, world.sidecarId); err != nil {
		t.Fatalf("a refresh of this device: %v", err)
	}

	answer := bind.finish(t)
	if answer.err != nil {
		t.Fatalf("the bind: %v", answer.err)
	}
	answer.unbind()
	if closeCount := host.discoverer.closeCount.Load(); closeCount != 1 {
		t.Fatalf("the unbind closed the host's tables %d times", closeCount)
	}
}

// The component's close finds a binding whole though its Bind has not answered yet: it ends the poll, which closes the
// host's tables, the publisher and the watch, and what Bind then answers unbinds nothing more.
func TestListenersComponentCloseEndsABindingItsBindHasNotAnswered(t *testing.T) {
	world := newTestListenersBindWorld(t)
	bind := world.holdBind("listeners_component.bind.after")
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		world.component.Close()
	}()
	select {
	case <-closed:
	case <-time.After(sidecar.ScaledForTest(30 * time.Second)):
		t.Fatal("the close waits for the bind to answer")
	}
	if closeCount := bind.host.discoverer.closeCount.Load(); closeCount != 1 {
		t.Fatalf("the close closed the host's tables %d times", closeCount)
	}
	if _, err := world.component.DumpNow(t.Context()); !errors.Is(err, sidecar.ErrListenersUnbound) {
		t.Fatalf("a dump after the close: %v", err)
	}
	inputCount := bind.host.inputCount.Load()
	answer := bind.finish(t)
	if answer.err != nil {
		t.Fatalf("the bind: %v", answer.err)
	}
	answer.unbind()
	if closeCount := bind.host.discoverer.closeCount.Load(); closeCount != 1 {
		t.Fatalf("the host's unbind after the close closed its tables again: %d", closeCount)
	}
	if later := bind.host.inputCount.Load(); later != inputCount {
		t.Fatalf("the list was built %d times after the close", later-inputCount)
	}
	if status := world.component.Status(); status.Bound {
		t.Fatal("bound after the close")
	}
}

// A Bind decides on what stands as it publishes, not on what stood as it was called: one another host's bind overtakes
// is refused, and its host left as it came.
func TestListenersComponentBindOvertakenByAnotherHost(t *testing.T) {
	world := newTestListenersBindWorld(t)
	bind := world.holdBind("listeners_component.bind.before")
	bind.host.expectUntouched(t, "a host whose bind is held")
	other := world.newHost()
	unbind, err := world.component.Bind(other.host)
	if err != nil {
		t.Fatalf("the host that overtakes: %v", err)
	}
	if answer := bind.finish(t); !errors.Is(answer.err, sidecar.ErrListenersBound) {
		t.Fatalf("the host overtaken: %v", answer.err)
	}
	bind.host.expectUntouched(t, "a host another overtook")
	unbind()
	if closeCount := other.discoverer.closeCount.Load(); closeCount != 1 {
		t.Fatalf("the unbind closed the overtaking host's tables %d times", closeCount)
	}
}

// A Bind the component's close overtakes is refused, and its host left as it came.
func TestListenersComponentBindOvertakenByTheClose(t *testing.T) {
	world := newTestListenersBindWorld(t)
	bind := world.holdBind("listeners_component.bind.before")
	world.component.Close()
	if answer := bind.finish(t); !errors.Is(answer.err, sidecar.ErrComputeComponentUnavailable) {
		t.Fatalf("a host the close overtook: %v", answer.err)
	}
	bind.host.expectUntouched(t, "a host the close overtook")
	if status := world.component.Status(); status.Bound {
		t.Fatal("bound after the close")
	}
}
