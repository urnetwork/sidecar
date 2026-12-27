//go:build !ios_extension && !sidecar_http && !js

// The state watch (support_state_watch.go): what may change State's view or the settings marks the watch; a change
// moves with the view and the settings and with nothing else, a read that only reached the service again moving none;
// an unreadable policy leaves the view out; the watch's last change marks the client closed, after which nothing
// changes, and a read the close overtook publishes nothing before it; and a client's own watch reads at each mark with
// no test to drive it. A manual client's test reads with publishState, as the watch's goroutine does at a mark.

package sidecar

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Waits for the state watch's change that satisfies ok.
func testSupportStateChangeAwait(t *testing.T, client *SupportClient, what string, ok func(change *SupportStateChange) bool) *SupportStateChange {
	t.Helper()
	deadline := time.After(testScaled(30 * time.Second))
	for {
		change, changed := client.StateChange()
		if ok(change) {
			return change
		}
		select {
		case <-changed:
		case <-deadline:
			t.Fatalf("%s: the state watch's change stayed %+v, %+v", what, change.State, change.Settings)
			return nil
		}
	}
}

// Reads the state watch as its goroutine does at the mark what was done must have left, and answers the change.
func testSupportStateRead(t *testing.T, client *SupportClient, what string) *SupportStateChange {
	t.Helper()
	select {
	case <-client.stateMarks:
	default:
		t.Fatalf("%s left the state watch no mark", what)
	}
	client.publishState()
	change, _ := client.StateChange()
	return change
}

// Each change of the view or the settings moves the revision by one; reached_at_ms alone moves nothing.
func TestSupportStateChangeMovesWithTheViewAndTheSettingsAlone(t *testing.T) {
	world := newTestSupportWorld(t)
	world.client.publishState()
	first, _ := world.client.StateChange()
	wantSettings := SupportSettingsView{SupportPersonKey: SupportPersonKey{Agents: true, AgentLogs: true}, NetworkAgents: true, NetworkLogs: true}
	if first.Revision == 0 || *first.State != (SupportStateView{Version: 1, Open: true, Unasked: true}) || *first.Settings != wantSettings {
		t.Fatalf("the first change: %d %+v %+v", first.Revision, first.State, first.Settings)
	}

	// a pass that reads the member's events reaches the service
	world.pass()
	reached := testSupportStateRead(t, world.client, "a pass that reached the service")
	if reached.Revision != first.Revision+1 || !reached.State.Reached || reached.State.ReachedAtMillis != world.clock.Now().UnixMilli() || *reached.Settings != wantSettings {
		t.Fatalf("the reach's change: %d %+v", reached.Revision, reached.State)
	}

	// a later pass reaches it again: only reached_at_ms moves, and the change keeps the one its read saw
	world.clock.advance(time.Minute)
	world.pass()
	if again := testSupportStateRead(t, world.client, "a pass that reached it again"); again != reached {
		t.Fatalf("a read that only reached the service again moved the change to %d %+v", again.Revision, again.State)
	}
	if state, err := world.client.State(); err != nil || state.ReachedAtMillis != world.clock.Now().UnixMilli() {
		t.Fatalf("State after the second read: %+v, %v", state, err)
	}

	// the person's switch
	if err := world.client.SetPersonKey(&SupportPersonKey{Agents: false, AgentLogs: true}); err != nil {
		t.Fatal(err)
	}
	switched := testSupportStateRead(t, world.client, "the person's switch")
	if switched.Revision != reached.Revision+1 || !switched.State.Reached || switched.Settings.Agents || !switched.Settings.AgentLogs {
		t.Fatalf("the switch's change: %d %+v %+v", switched.Revision, switched.State, switched.Settings)
	}

	// the network's pause, from new sources, which forget the reach
	world.sources.network = &SupportNetworkSettings{Egress: SupportEgressOn, Agents: true, Logs: true, Paused: true}
	world.client.SetSources(world.sources.all())
	paused := testSupportStateRead(t, world.client, "new sources")
	if paused.Revision != switched.Revision+1 || paused.State.Reason != SupportStatePaused || paused.State.Open || paused.State.Reached || paused.Settings.NetworkAgents || paused.Settings.NetworkLogs {
		t.Fatalf("the pause's change: %+v %+v", paused.State, paused.Settings)
	}

	// a policy the client cannot read: State answers an error, so the change carries no view, and the network's
	// permissions close
	sources := world.sources.all()
	sources.Network = testSupportStateNetwork(func() (*SupportNetworkSettings, error) {
		return nil, ErrComputePolicyUnread
	})
	world.client.SetSources(sources)
	unread := testSupportStateRead(t, world.client, "sources whose policy is unread")
	if unread.Revision != paused.Revision+1 || unread.State != nil || unread.Settings == nil || unread.Settings.NetworkAgents || unread.Settings.Agents || !unread.Settings.AgentLogs {
		t.Fatalf("the unread policy's settings: %+v", unread.Settings)
	}
}

// The release's switch off reads release_off from the first change, and no pass moves it.
func TestSupportStateChangeReadsTheReleaseSwitch(t *testing.T) {
	world := newTestSupportWorld(t)
	world.client.settings.ServiceEnabled = false
	world.client.SetSources(world.sources.all())
	off := testSupportStateRead(t, world.client, "new sources")
	if off.State == nil || off.State.Reason != SupportStateReleaseOff || off.State.Open {
		t.Fatalf("the switch off: %+v", off.State)
	}
	world.pass()
	if again := testSupportStateRead(t, world.client, "a pass with the switch off"); again != off {
		t.Fatalf("a pass with the switch off moved the change to %+v", again.State)
	}
}

// Close ends the watch with a change marked closed, which a waiter wakes to, and nothing changes after it.
func TestSupportStateChangeEndsWithTheClient(t *testing.T) {
	world := newTestSupportWorld(t)
	world.client.publishState()
	_, changed := world.client.StateChange()
	world.client.Close()
	select {
	case <-changed:
	default:
		t.Fatal("no change at the close")
	}
	last, _ := world.client.StateChange()
	if !last.Closed || last.State != nil || last.Settings != nil {
		t.Fatalf("the last change: %+v", last)
	}
	world.client.publishState()
	world.client.SetSources(world.sources.all())
	if err := world.client.SetPersonKey(&SupportPersonKey{}); err != nil {
		t.Fatal(err)
	}
	if again, _ := world.client.StateChange(); again != last {
		t.Fatalf("a change after the close: %+v", again)
	}
	if _, err := world.client.AwaitStateChange(context.Background(), last.Revision); err != ErrSupportUnavailable {
		t.Fatalf("a long poll after the close: %v", err)
	}
}

// A long poll answers the change once its revision differs from the caller's, at once when it already does, and the
// latest change unmoved when its context ends first.
func TestSupportStateChangeLongPollAnswersAtTheNextRevision(t *testing.T) {
	world := newTestSupportWorld(t)
	world.client.publishState()
	first, err := world.client.AwaitStateChange(context.Background(), 0)
	if err != nil || first.Revision == 0 || first.State == nil {
		t.Fatalf("the first poll: %+v, %v", first, err)
	}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	if unmoved, err := world.client.AwaitStateChange(ended, first.Revision); err != nil || unmoved != first {
		t.Fatalf("a poll whose context ended: %+v, %v", unmoved, err)
	}
	polled := make(chan *SupportStateChange, 1)
	go func() {
		change, err := world.client.AwaitStateChange(context.Background(), first.Revision)
		if err != nil {
			change = nil
		}
		polled <- change
	}()
	if err := world.client.SetPersonKey(&SupportPersonKey{Agents: false, AgentLogs: false}); err != nil {
		t.Fatal(err)
	}
	testSupportStateRead(t, world.client, "the person's switch")
	next := testSupportStateAwait(t, polled, "the poll's answer")
	if next == nil || next.Revision == first.Revision || next.Settings == nil || next.Settings.Agents || next.Settings.AgentLogs {
		t.Fatalf("the poll answered %+v", next)
	}
}

// A client's own watch reads first as it starts and then at each mark, with no test to drive it, and its last change
// at Close wakes a long poll.
func TestSupportStateWatchRunsWithTheClient(t *testing.T) {
	settings := DefaultSupportSettings()
	// each pass answers ErrSupportUnavailable at once, with no I/O
	settings.ServiceEnabled = false
	sources := &testSupportSources{host: testSupportServiceHost, current: 2, acknowledged: 2}
	store := newTestMemoryStore()
	client, err := NewSupportClient(&SupportClientArgs{
		Host: &testSupportHost{}, Settings: settings, Store: func() (SidecarStore, error) { return store, nil }, Sources: sources.all(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	off := testSupportStateChangeAwait(t, client, "the first read", func(change *SupportStateChange) bool {
		return change.State != nil && change.Settings != nil
	})
	if off.State.Reason != SupportStateReleaseOff || !off.Settings.Agents {
		t.Fatalf("the first change: %+v %+v", off.State, off.Settings)
	}
	if err := client.SetPersonKey(&SupportPersonKey{Agents: false, AgentLogs: true}); err != nil {
		t.Fatal(err)
	}
	switched := testSupportStateChangeAwait(t, client, "the person's switch", func(change *SupportStateChange) bool {
		return change.Settings != nil && !change.Settings.Agents
	})
	if switched.Revision != off.Revision+1 || switched.State.Reason != SupportStateReleaseOff {
		t.Fatalf("the switch's change: %d %+v", switched.Revision, switched.State)
	}
	polled := make(chan error, 1)
	go func() {
		_, err := client.AwaitStateChange(context.Background(), switched.Revision)
		polled <- err
	}()
	client.Close()
	select {
	case err := <-polled:
		if err != ErrSupportUnavailable {
			t.Fatalf("the long poll at the close: %v", err)
		}
	case <-time.After(testScaled(30 * time.Second)):
		t.Fatal("the long poll outlived the client")
	}
	if last, _ := client.StateChange(); !last.Closed || last.Revision != switched.Revision+1 {
		t.Fatalf("the last change: %+v", last)
	}
}

// A read the close overtakes publishes nothing, so the close's change comes one past the change before it: settings
// read once the client's context has ended find the network's permissions closed, which no source changed.
func TestSupportStateWatchPublishesNoReadTheCloseOvertook(t *testing.T) {
	settings := DefaultSupportSettings()
	// each pass answers ErrSupportUnavailable at once, with no I/O, so the store is read by the watch alone
	settings.ServiceEnabled = false
	sources := &testSupportSources{host: testSupportServiceHost, current: 2, acknowledged: 2}
	store := newTestMemoryStore()
	// once armed, the next read of the store, the watch's of the person's key, waits there until the test lets it go
	var holdNextRead atomic.Bool
	reading := make(chan struct{})
	proceed := make(chan struct{})
	release := sync.OnceFunc(func() { close(proceed) })
	client, err := NewSupportClient(&SupportClientArgs{
		Host: &testSupportHost{}, Settings: settings, Sources: sources.all(),
		Store: func() (SidecarStore, error) {
			if holdNextRead.CompareAndSwap(true, false) {
				close(reading)
				<-proceed
			}
			return store, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	defer release()
	first := testSupportStateChangeAwait(t, client, "the first read", func(change *SupportStateChange) bool {
		return change.State != nil && change.Settings != nil
	})
	if !first.Settings.NetworkAgents || !first.Settings.NetworkLogs {
		t.Fatalf("the first change: %+v", first.Settings)
	}
	holdNextRead.Store(true)
	client.markState()
	select {
	case <-reading:
	case <-time.After(testScaled(30 * time.Second)):
		t.Fatal("the watch read nothing at the mark")
	}
	// the watch holds its lock mid-read, so nothing publishes until it lets go
	before, _ := client.StateChange()
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		client.Close()
	}()
	select {
	case <-client.ctx.Done():
	case <-time.After(testScaled(30 * time.Second)):
		t.Fatal("the close never ended the client's context")
	}
	release()
	select {
	case <-closed:
	case <-time.After(testScaled(30 * time.Second)):
		t.Fatal("the close outlived the watch's read")
	}
	if last, _ := client.StateChange(); !last.Closed || last.Revision != before.Revision+1 {
		t.Fatalf("the last change: %+v, after %+v", last, before)
	}
}
