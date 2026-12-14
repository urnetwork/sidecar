//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// ur daemon's listeners.watch (LSTN-M13-14; DESIGN-COMPUTE §26.8, §26.10, D-LSTN-14): a long poll of List's answer by its
// cursor over a view of the network's lists the daemon holds open while callers poll, on a world's fake clock: the
// first call answering the cursor alone; a call at the cursor waiting, then answered at once by a file another device
// writes or by this device's own list moving; one answered at its wait's end, unchanged or by a change no view is told;
// a caller whose session ended answered at once; and the view closed once no one polls.

package sidecar_test

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// One listeners.watch call's answer.
type testListenersWatchAnswer struct {
	reply *sidecar.DaemonListenersWatchReply
	err   error
}

// Starts one listeners.watch call with params on a goroutine of its own, from a control session whose end sessionDone
// closes; its answer comes on the channel returned.
func testListenersWatch(t *testing.T, method *sidecar.DaemonMethod, params *sidecar.DaemonListenersWatchParams, sessionDone <-chan struct{}) <-chan *testListenersWatchAnswer {
	t.Helper()
	data, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	answered := make(chan *testListenersWatchAnswer, 1)
	go func() {
		reply, err := method.Handler(context.Background(), &sidecar.DaemonCall{Hello: &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl},
			Params: data, SessionDone: sessionDone})
		answer := &testListenersWatchAnswer{err: err}
		if err == nil {
			answer.reply = reply.(*sidecar.DaemonListenersWatchReply)
		}
		answered <- answer
	}()
	return answered
}

// The call's answer, which a bounded wait must see.
func testListenersWatchAnswered(t *testing.T, answered <-chan *testListenersWatchAnswer) *sidecar.DaemonListenersWatchReply {
	t.Helper()
	select {
	case answer := <-answered:
		if answer.err != nil {
			t.Fatal(answer.err)
		}
		return answer.reply
	case <-time.After(sidecar.ScaledForTest(30 * time.Second)):
		t.Fatal("the watch did not answer")
		return nil
	}
}

// Nothing answered the call yet.
func testListenersWatchWaiting(t *testing.T, answered <-chan *testListenersWatchAnswer) {
	t.Helper()
	select {
	case answer := <-answered:
		t.Fatalf("a waiting call answered: %+v, %v", answer.reply, answer.err)
	default:
	}
}

// Waits until clock holds a timer at at: a call has reached its wait.
func testListenersAwaitTimerAt(t *testing.T, clock *sidecartest.FakeClock, at time.Time) {
	t.Helper()
	deadline := time.After(sidecar.ScaledForTest(30 * time.Second))
	for {
		pending, added := clock.WatchTimers()
		if slices.ContainsFunc(pending, func(pendingAt time.Time) bool { return pendingAt.Equal(at) }) {
			return
		}
		select {
		case <-added:
		case <-deadline:
			t.Fatalf("no timer at %s: %v", at, pending)
		}
	}
}

// The world's leases of the network's files, taken and released.
func testListenersLeaseCounts(world *testListenersWorld) (int, int) {
	world.viewFiles.stateLock.Lock()
	defer world.viewFiles.stateLock.Unlock()
	return world.viewFiles.leases, world.viewFiles.releases
}

// A member's desktop the world's config gains, with a list at port 8080 written by it, which tells the view.
func testListenersWatchDesktop(t *testing.T, world *testListenersWorld) *sidecar.ListenersViewDevice {
	t.Helper()
	desktop := &sidecar.ListenersViewDevice{SidecarId: sidecar.NewId(), ClientName: "desktop", PrivateName: "desktop.net.ur.example",
		MemberId: sidecar.NewId(), Address: netip.MustParseAddr("100.64.0.4")}
	func() {
		world.viewNetwork.stateLock.Lock()
		defer world.viewNetwork.stateLock.Unlock()
		world.viewNetwork.config.Devices = append(world.viewNetwork.config.Devices, desktop)
	}()
	data, err := sidecar.MarshalListenersFile(&protocol.ListenersFile{V: sidecar.ListenersFileVersion, Sidecar: desktop.SidecarId.Bytes(),
		Updated: world.clock.Now().UnixMilli(), Entries: []*protocol.ListenersEntry{testListenersViewSocket(8080, "node")}}, world.settings)
	if err != nil {
		t.Fatal(err)
	}
	world.viewFiles.write(desktop.SidecarId, desktop.SidecarId, data)
	return desktop
}

// The first call answers the cursor alone and opens the view, its lease taken; a call at that cursor waits, and a file
// another device writes, told to the view, answers it at once with a new cursor; so does this device's own list
// moving; a call whose wait ends with nothing changed answers its own cursor; listeners.watch is no Confirm method.
func TestDaemonListenersWatchAnswersAtAChange(t *testing.T) {
	world := newTestListenersWorld(t, &testListenersDevice{ack: testListenersPersonAck})
	harness := false
	watch := testListenersDaemonMethods(world, &harness)[sidecar.DaemonMethodListenersWatch]
	if watch == nil || watch.Confirm || !watch.Network {
		t.Fatalf("listeners.watch: %+v", watch)
	}
	params := func(cursor string) *sidecar.DaemonListenersWatchParams {
		return &sidecar.DaemonListenersWatchParams{IncludeOwnView: true, Cursor: cursor}
	}
	first := testListenersWatchAnswered(t, testListenersWatch(t, watch, params(""), nil))
	if first.Cursor == "" || first.Changed {
		t.Fatalf("the first call: %+v", first)
	}
	if leases, _ := testListenersLeaseCounts(world); leases != 1 {
		t.Fatalf("the watch's view took %d leases", leases)
	}

	// another device's file, told to the view, answers a waiting call at once
	waiting := testListenersWatch(t, watch, params(first.Cursor), nil)
	testListenersAwaitTimerAt(t, world.clock, world.clock.Now().Add(world.settings.DaemonWatchWait))
	testListenersWatchWaiting(t, waiting)
	testListenersWatchDesktop(t, world)
	written := testListenersWatchAnswered(t, waiting)
	if !written.Changed || written.Cursor == first.Cursor {
		t.Fatalf("after another device's file: %+v", written)
	}

	// this device's own list moving answers a waiting call at once
	waiting = testListenersWatch(t, watch, params(written.Cursor), nil)
	testListenersAwaitTimerAt(t, world.clock, world.clock.Now().Add(world.settings.DaemonWatchWait))
	testListenersWatchWaiting(t, waiting)
	world.setMaps(8000)
	moved := testListenersWatchAnswered(t, waiting)
	if !moved.Changed || moved.Cursor == written.Cursor {
		t.Fatalf("after this device's own list moved: %+v", moved)
	}

	// a wait that ends with nothing changed answers the caller's own cursor
	waiting = testListenersWatch(t, watch, params(moved.Cursor), nil)
	at := world.clock.Now().Add(world.settings.DaemonWatchWait)
	testListenersAwaitTimerAt(t, world.clock, at)
	world.clock.AdvanceTo(at)
	if unchanged := testListenersWatchAnswered(t, waiting); unchanged.Changed || unchanged.Cursor != moved.Cursor {
		t.Fatalf("a wait that ended unchanged: %+v", unchanged)
	}
	if leases, _ := testListenersLeaseCounts(world); leases != 1 {
		t.Fatalf("the calls took %d leases", leases)
	}
}

// The answer is read again at a wait's end, so a change no view is told, a device's name in the config, reaches the
// caller then; a caller whose session ended is answered at once; and once no caller has polled for twice the wait, the
// view closes, its lease released.
func TestDaemonListenersWatchRereadsAtTheWaitsEnd(t *testing.T) {
	world := newTestListenersWorld(t, &testListenersDevice{ack: testListenersPersonAck})
	harness := false
	watch := testListenersDaemonMethods(world, &harness)[sidecar.DaemonMethodListenersWatch]
	params := func(cursor string) *sidecar.DaemonListenersWatchParams {
		return &sidecar.DaemonListenersWatchParams{Cursor: cursor}
	}
	desktop := testListenersWatchDesktop(t, world)
	first := testListenersWatchAnswered(t, testListenersWatch(t, watch, params(""), nil))

	waiting := testListenersWatch(t, watch, params(first.Cursor), nil)
	at := world.clock.Now().Add(world.settings.DaemonWatchWait)
	testListenersAwaitTimerAt(t, world.clock, at)
	func() {
		world.viewNetwork.stateLock.Lock()
		defer world.viewNetwork.stateLock.Unlock()
		desktop.ClientName = "workstation"
	}()
	testListenersWatchWaiting(t, waiting)
	world.clock.AdvanceTo(at)
	renamed := testListenersWatchAnswered(t, waiting)
	if !renamed.Changed || renamed.Cursor == first.Cursor {
		t.Fatalf("a rename read at the wait's end: %+v", renamed)
	}

	// a caller that left is answered at once, its own cursor
	ended := make(chan struct{})
	close(ended)
	if left := testListenersWatchAnswered(t, testListenersWatch(t, watch, params(renamed.Cursor), ended)); left.Changed || left.Cursor != renamed.Cursor {
		t.Fatalf("a caller that left: %+v", left)
	}

	// no caller for twice the wait: the view closes, on the clock's own move, since its timers fire there; each call
	// left as it answered
	if _, releases := testListenersLeaseCounts(world); releases != 0 {
		t.Fatalf("the view closed while callers polled: %d releases", releases)
	}
	world.clock.AdvanceTo(world.clock.Now().Add(2*world.settings.DaemonWatchWait - time.Second))
	if _, releases := testListenersLeaseCounts(world); releases != 0 {
		t.Fatal("the view closed before twice the wait")
	}
	world.clock.AdvanceTo(world.clock.Now().Add(time.Second))
	if leases, releases := testListenersLeaseCounts(world); leases != 1 || releases != 1 {
		t.Fatalf("the idle view: %d leases, %d releases", leases, releases)
	}
}
