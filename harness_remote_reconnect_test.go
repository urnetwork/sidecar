//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A device whose connection drops while its agents go on, and the views of it that share the connection.
type testHarnessReconnect struct {
	t     *testing.T
	world *testSshDevices
	host  *harnessManagementHost
	// the dials, each of which goes on once the test lets it
	dials chan struct{}
	goOn  chan struct{}
	// while set, the device answers a new connection and then refuses all that is asked on it
	isRefusing atomic.Bool
	// it refuses now
	isClosed atomic.Bool
	refused  chan struct{}
}

// The device keeps the newest eventCount events of each agent, and sends at most three of them at once.
func newTestHarnessReconnect(t *testing.T, eventCount int) *testHarnessReconnect {
	t.Helper()
	world := newTestSshDevices(t)
	testHarnessManagementHost(t, world, false)
	settings := *world.server.target.settings
	settings.DaemonViewEventCount = eventCount
	settings.DaemonViewReplyEventCount = 3
	world.server.target.settings = &settings
	world.server.target.viewLog()
	local := *world.local.settings
	local.RemoteHarnessProbeInterval = 10 * time.Millisecond
	world.local.settings = &local
	self := &testHarnessReconnect{t: t, world: world, dials: make(chan struct{}, 64), goOn: make(chan struct{}, 64), refused: make(chan struct{}, 64)}
	name := "device:" + world.desktop.sidecarId.String()
	self.host = &harnessManagementHost{name: name, core: &Sidecar{settings: &SidecarSettings{Ssh: &local}}, owners: map[*HarnessManagement]bool{}}
	self.host.open = func(ctx context.Context, target string) (*HarnessRemoteSession, error) {
		self.dials <- struct{}{}
		select {
		case <-self.goOn:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if self.isClosed.Load() {
			// only then, since a test may hold the device's lock
			self.refuse(false)
		}
		_, conn, done := world.connect(t)
		t.Cleanup(func() {
			conn.Close()
			<-done
		})
		args, err := world.local.openSession(ctx, conn, world.desktop.sidecarId, Id{}, world.sign)
		if err != nil {
			return nil, err
		}
		args.targetName = target
		link, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
		if err == nil && self.isRefusing.Load() {
			self.refuse(true)
			self.refused <- struct{}{}
		}
		return link, err
	}
	return self
}

func (self *testHarnessReconnect) refuse(isRefusing bool) {
	h := self.world.server.target
	h.stateLock.Lock()
	defer h.stateLock.Unlock()
	h.closed = isRefusing
	self.isClosed.Store(isRefusing)
}

// Another open agent of the device.
func (self *testHarnessReconnect) agent(name string) *harnessAgent {
	h := self.world.server.target
	agent := testHarnessManageAgent(h, NewId(), NewId(), name, "local-gemma")
	agent.subscribers = newHarnessSubscribers(h.settings, h.log)
	h.stateLock.Lock()
	defer h.stateLock.Unlock()
	h.agents[agent.id] = agent
	return agent
}

func (self *testHarnessReconnect) emit(agent *harnessAgent, count int) {
	self.t.Helper()
	for range count {
		if err := self.world.server.target.Emit(agent.id, NewHarnessAgentStartEvent()); err != nil {
			self.t.Fatal(err)
		}
	}
}

func (self *testHarnessReconnect) close(agent *harnessAgent) {
	func() {
		agent.stateLock.Lock()
		defer agent.stateLock.Unlock()
		agent.closed = true
	}()
	self.world.server.target.viewClosed(agent.id)
}

// One view, and the numbers of the events that it was given.
type testHarnessReconnectView struct {
	owner *HarnessManagement
	seqs  chan uint64
}

func (self *testHarnessReconnect) watch(options *HarnessWatchOptions) *testHarnessReconnectView {
	self.t.Helper()
	owner, err := self.host.acquire(self.t.Context())
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(func() { owner.Close() })
	view := &testHarnessReconnectView{owner: owner, seqs: make(chan uint64, 64)}
	if err := owner.Watch(self.t.Context(), options, func(event *HarnessEvent) { view.seqs <- event.Seq }); err != nil {
		self.t.Fatal(err)
	}
	return view
}

// Waits for the events with these numbers, and that no other came before them.
func (self *testHarnessReconnect) expect(what string, view *testHarnessReconnectView, seqs ...uint64) {
	self.t.Helper()
	for i, want := range seqs {
		select {
		case seq := <-view.seqs:
			if seq != want {
				self.t.Fatalf("%s: event %d, want %v from %d on", what, seq, seqs, i)
			}
		case <-time.After(20 * time.Second):
			self.t.Fatalf("%s: event %d of %v did not come: %v", what, want, seqs, self.missed(view))
		}
	}
}

func (self *testHarnessReconnect) missed(view *testHarnessReconnectView) error {
	_, err := view.owner.Agents(self.t.Context())
	return err
}

// Drops the connection, runs away while there is none, and lets the views reconnect.
func (self *testHarnessReconnect) drop(away func()) {
	self.t.Helper()
	self.host.lock.Lock()
	link := self.host.link
	self.host.lock.Unlock()
	for 0 < len(self.dials) {
		<-self.dials
	}
	for 0 < len(self.goOn) {
		<-self.goOn
	}
	link.Close()
	select {
	case <-self.dials:
	case <-time.After(20 * time.Second):
		self.t.Fatal("no dial after the connection dropped")
	}
	away()
	for range cap(self.goOn) {
		self.goOn <- struct{}{}
	}
}

// The views of one device share its connection. After a drop, one whose next event the device no longer has ends, and is
// told why, and so is one whose agent closed meanwhile, whose last events nothing can say. The others go on from the event
// each had, and miss none.
func TestHarnessRemoteReconnectEndsTheViewWithTheGap(t *testing.T) {
	self := newTestHarnessReconnect(t, 4)
	for range cap(self.goOn) {
		self.goOn <- struct{}{}
	}
	busy, calm, closing := self.agent("busy"), self.agent("calm"), self.agent("closing")
	only := func(agent *harnessAgent, from map[string]uint64) *HarnessWatchOptions {
		return &HarnessWatchOptions{Agents: []string{agent.id.String()}, From: from}
	}
	gapped := self.watch(only(busy, nil))
	// told that it has every event since the first
	whole := self.watch(only(busy, map[string]uint64{busy.id.String(): 0}))
	going := self.watch(only(calm, nil))
	ended := self.watch(only(closing, nil))
	status := self.watch(&HarnessWatchOptions{Agents: []string{calm.id.String()}, Level: "status"})
	self.emit(busy, 1)
	self.emit(calm, 1)
	self.emit(closing, 1)
	self.expect("busy", gapped, 1)
	self.expect("busy from the first", whole, 1)
	self.expect("calm", going, 1)
	self.expect("closing", ended, 1)
	self.expect("calm's status", status, 1)
	self.drop(func() {
		self.emit(busy, 10)
		self.emit(calm, 2)
		self.emit(closing, 1)
		self.close(closing)
	})
	self.expect("calm after the drop", going, 2, 3)
	self.expect("calm's status after the drop", status, 2, 3)
	self.emit(calm, 1)
	self.expect("calm's next", going, 4)
	for name, view := range map[string]*testHarnessReconnectView{"gapped": gapped, "whole": whole, "ended": ended} {
		if err := self.missed(view); !errors.Is(err, ErrHarnessRemoteMissed) || 0 < len(view.seqs) {
			t.Errorf("%s: %v, %d more events", name, err, len(view.seqs))
		}
	}
	for name, view := range map[string]*testHarnessReconnectView{"going": going, "status": status} {
		if err := self.missed(view); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	// the session is opened again from the oldest event kept, and another drop with nothing lost ends no view
	again := self.watch(only(busy, map[string]uint64{busy.id.String(): 0}))
	self.expect("busy again", again, 8, 9, 10, 11)
	self.drop(func() { self.emit(busy, 2) })
	self.expect("busy after the second drop", again, 12, 13)
	if err := self.missed(again); err != nil {
		t.Fatal(err)
	}
}

// A view of every agent goes on in each of them after a drop with nothing lost, and beside a view that brings a cursor the
// device cannot serve, which is refused alone.
func TestHarnessRemoteReconnectOfEveryAgent(t *testing.T) {
	self := newTestHarnessReconnect(t, 4)
	for range cap(self.goOn) {
		self.goOn <- struct{}{}
	}
	first, second := self.agent("first"), self.agent("second")
	every := self.watch(&HarnessWatchOptions{})
	self.emit(first, 1)
	self.expect("every agent", every, 1)
	self.emit(second, 1)
	self.expect("every agent", every, 1)
	self.drop(func() {})
	self.emit(first, 1)
	self.expect("every agent after a drop with nothing lost", every, 2)
	// one at a time, since a view that falls further behind than the device keeps loses its connection
	for want := uint64(3); want <= 12; want += 1 {
		self.emit(first, 1)
		self.expect("every agent", every, want)
	}
	// a cursor the device cannot serve is refused to the view that brings it alone
	owner, err := self.host.acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	name := first.id.String()
	asked := &HarnessWatchOptions{Agents: []string{name}, From: map[string]uint64{name: 2}}
	if err := owner.Watch(t.Context(), asked, func(*HarnessEvent) {}); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatalf("a cursor with a gap: %v", err)
	}
	self.emit(second, 1)
	self.expect("every agent beside a refused one", every, 2)

	// it has all of one that closes, so it goes on without it, also beside a view of that one alone, which ends
	named := self.watch(&HarnessWatchOptions{Agents: []string{second.id.String()}})
	self.close(second)
	self.drop(func() {})
	self.emit(first, 1)
	self.expect("every agent after one closed", every, 13)
	if err := self.missed(every); err != nil {
		t.Fatal(err)
	}
	if err := self.missed(named); !errors.Is(err, ErrHarnessRemoteMissed) {
		t.Fatalf("a view of the one that closed: %v", err)
	}
	// one that was started while the link was down has told it nothing of its first events
	self.drop(func() { self.emit(self.agent("third"), 1) })
	// with that the last view of the device ended, and one that is opened after it begins at the oldest event kept
	again := self.watch(&HarnessWatchOptions{Agents: []string{name}, From: map[string]uint64{name: 0}})
	if err := self.missed(every); !errors.Is(err, ErrHarnessRemoteMissed) {
		t.Fatalf("an agent started meanwhile: %v", err)
	}
	self.expect("opened after the last one ended", again, 10, 11, 12, 13)
	self.emit(first, 1)
	self.expect("the next of the one opened again", again, 14)
}

// Two views opened one after the other, once the last one on the link ended of a gap. Each begins at the oldest event kept,
// for which the device is dialed once, since a link takes one subscription. The first misses nothing of what comes while the
// second opens, and gets nothing twice.
func TestHarnessRemoteReconnectOpensTwoAfterTheLastEnded(t *testing.T) {
	self := newTestHarnessReconnect(t, 6)
	for range cap(self.goOn) {
		self.goOn <- struct{}{}
	}
	busy := self.agent("busy")
	name := busy.id.String()
	open := func(what string) *testHarnessReconnectView {
		for 0 < len(self.dials) {
			<-self.dials
		}
		view := self.watch(&HarnessWatchOptions{Agents: []string{name}, From: map[string]uint64{name: 0}})
		if dials := len(self.dials); dials != 1 {
			t.Fatalf("%s: %d dials", what, dials)
		}
		<-self.dials
		return view
	}
	last := self.watch(&HarnessWatchOptions{Agents: []string{name}, From: map[string]uint64{name: 0}})
	self.emit(busy, 1)
	self.expect("before the drop", last, 1)
	self.drop(func() { self.emit(busy, 10) })
	for end := time.Now().Add(20 * time.Second); !errors.Is(self.missed(last), ErrHarnessRemoteMissed); time.Sleep(time.Millisecond) {
		if end.Before(time.Now()) {
			t.Fatalf("the view with the gap: %v", self.missed(last))
		}
	}

	first := open("the first")
	self.expect("the first", first, 6, 7, 8, 9, 10, 11)
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		// fewer than the device keeps, whatever of them comes while the link is dialed again
		for range 3 {
			self.world.server.target.Emit(busy.id, NewHarnessAgentStartEvent())
			time.Sleep(time.Millisecond)
		}
	}()
	second := open("the second")
	<-sent
	self.expect("the first, while the second opened", first, 12, 13, 14)
	begin := uint64(0)
	select {
	case begin = <-second.seqs:
	case <-time.After(20 * time.Second):
		t.Fatal("the second got nothing")
	}
	// the oldest kept, as the device had it when the second began
	if begin < 6 || 9 < begin {
		t.Fatalf("the second begins at %d", begin)
	}
	for seq := begin + 1; seq <= 14; seq += 1 {
		self.expect("the second", second, seq)
	}
	self.emit(busy, 1)
	self.expect("the first, after both are open", first, 15)
	self.expect("the second, after both are open", second, 15)
	if len(self.dials) != 0 || 0 < len(first.seqs) || 0 < len(second.seqs) {
		t.Fatalf("%d more dials, %d and %d more events", len(self.dials), len(first.seqs), len(second.seqs))
	}
	for what, view := range map[string]*testHarnessReconnectView{"first": first, "second": second} {
		if err := self.missed(view); err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
}

// Which agents are still open can be unknown for a while after the link is back. No view ends of that, not even one whose
// agent did close. All of them ask again until the list is there, and only then does the one that names a closed agent end.
func TestHarnessRemoteReconnectWithoutTheList(t *testing.T) {
	for name, isBesideAll := range map[string]bool{"beside a view of every agent": true, "each named": false} {
		self := newTestHarnessReconnect(t, 4)
		for range cap(self.goOn) {
			self.goOn <- struct{}{}
		}
		staying, closing := self.agent("staying"), self.agent("closing")
		views := map[string]*testHarnessReconnectView{
			"staying": self.watch(&HarnessWatchOptions{Agents: []string{staying.id.String()}}),
			"closing": self.watch(&HarnessWatchOptions{Agents: []string{closing.id.String()}}),
		}
		if isBesideAll {
			views["every"] = self.watch(&HarnessWatchOptions{})
		}
		self.emit(staying, 1)
		for _, of := range []string{"staying", "every"} {
			if view := views[of]; view != nil {
				self.expect(name+", "+of, view, 1)
			}
		}
		self.isRefusing.Store(true)
		self.drop(func() { self.close(closing) })
		for range 3 {
			select {
			case <-self.refused:
			case <-time.After(20 * time.Second):
				t.Fatalf("%s: the views did not ask again", name)
			}
			for of, view := range views {
				if err := self.missed(view); errors.Is(err, ErrHarnessRemoteMissed) {
					t.Fatalf("%s: the view of %s ended without the list", name, of)
				}
			}
		}
		self.isRefusing.Store(false)
		for end := time.Now().Add(20 * time.Second); self.missed(views["staying"]) != nil; time.Sleep(time.Millisecond) {
			if end.Before(time.Now()) {
				t.Fatalf("%s: no link with the list there: %v", name, self.missed(views["staying"]))
			}
		}
		self.emit(staying, 1)
		for of, view := range views {
			if of != "closing" {
				self.expect(name+", "+of+" with the list there", view, 2)
			}
			if err := self.missed(view); errors.Is(err, ErrHarnessRemoteMissed) != (of == "closing") {
				t.Errorf("%s: the view of %s with the list there: %v", name, of, err)
			}
		}
	}
}

// A device that is open and doesn't answer a subscription loses its connection after the time that a new one has. Until then
// every other call of its views waits, and after it they go on.
func TestHarnessRemoteSubscribeOnAnOpenLinkEnds(t *testing.T) {
	self := newTestHarnessReconnect(t, 4)
	for range cap(self.goOn) {
		self.goOn <- struct{}{}
	}
	busy := self.agent("busy")
	owner, err := self.host.acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	setLimit := func(limit time.Duration) {
		self.host.lock.Lock()
		defer self.host.lock.Unlock()
		self.host.core.settings.Ssh.EvidenceTimeout = limit
	}
	limit := self.host.core.settings.Ssh.EvidenceTimeout
	setLimit(100 * time.Millisecond)
	device := self.world.server.target
	options := &HarnessWatchOptions{Agents: []string{busy.id.String()}}
	// nothing that needs the device's state is answered
	device.stateLock.Lock()
	ended := make(chan error, 1)
	go func() { ended <- owner.Watch(t.Context(), options, func(*HarnessEvent) {}) }()
	isEnded := false
	select {
	case err = <-ended:
		isEnded = true
	case <-time.After(20 * time.Second):
	}
	device.stateLock.Unlock()
	if !isEnded || err == nil {
		t.Fatalf("a subscription that isn't answered: ended %t, %v", isEnded, err)
	}
	setLimit(limit)
	// the link is opened again by itself
	view := &testHarnessReconnectView{owner: owner, seqs: make(chan uint64, 64)}
	deadline := time.Now().Add(20 * time.Second)
	for owner.Watch(t.Context(), options, func(event *HarnessEvent) { view.seqs <- event.Seq }) != nil {
		if time.Now().After(deadline) {
			t.Fatal("no subscription after it")
		}
		time.Sleep(10 * time.Millisecond)
	}
	self.emit(busy, 1)
	self.expect("after it", view, 1)
}

// A context that tells when what it was given to waits on it.
type testHarnessWaitedContext struct {
	context.Context
	waited func()
}

func (self *testHarnessWaitedContext) Done() <-chan struct{} {
	self.waited()
	return self.Context.Done()
}

// Runs one call of a view, and returns once it waits for its turn, or for its answer.
func (self *testHarnessReconnect) begin(call func(ctx context.Context) error) chan error {
	self.t.Helper()
	waits, ended := make(chan struct{}), make(chan error, 1)
	ctx := &testHarnessWaitedContext{Context: self.t.Context(), waited: sync.OnceFunc(func() { close(waits) })}
	go func() { ended <- call(ctx) }()
	select {
	case <-waits:
	case err := <-ended:
		self.t.Fatalf("a call did not wait: %v", err)
	case <-time.After(20 * time.Second):
		self.t.Fatal("a call did not begin")
	}
	// from the look at the context to the place in the line
	time.Sleep(20 * time.Millisecond)
	return ended
}

func (self *testHarnessReconnect) end(what string, ended chan error) error {
	self.t.Helper()
	select {
	case err := <-ended:
		return err
	case <-time.After(20 * time.Second):
		self.t.Fatalf("%s did not end", what)
		return nil
	}
}

// The link's one slot, which a call that the device is slow to answer has. Taken here, every other call waits as behind one.
func (self *testHarnessReconnect) hold() (release func()) {
	self.host.lock.Lock()
	defer self.host.lock.Unlock()
	link := self.host.link
	link.busy <- struct{}{}
	return func() { <-link.busy }
}

func (self *testHarnessReconnect) stop(owner *HarnessManagement, agent *harnessAgent) func(ctx context.Context) error {
	return func(ctx context.Context) error { return owner.Command(ctx, agent.id, HarnessRpcAbort, "") }
}

// While a device takes its time over a call of one view, the events of its agents reach every view. One that opens or
// closes meanwhile replaces the link that they share only after the answer, so the call isn't cut off.
func TestHarnessRemoteEventsGoOnWhileACallWaits(t *testing.T) {
	self := newTestHarnessReconnect(t, 16)
	for range cap(self.goOn) {
		self.goOn <- struct{}{}
	}
	calm, slow := self.agent("calm"), self.agent("slow")
	options := func() *HarnessWatchOptions { return &HarnessWatchOptions{Agents: []string{calm.id.String()}} }
	asking, going, leaving := self.watch(options()), self.watch(options()), self.watch(options())
	self.emit(calm, 1)
	self.expect("before the call", going, 1)
	opening, err := self.host.acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { opening.Close() })

	release := self.hold()
	stopped := self.begin(self.stop(asking.owner, slow))
	self.emit(calm, 1)
	self.expect("while the call waits", going, 2)
	opened := make(chan uint64, 64)
	watched := self.begin(func(ctx context.Context) error {
		return opening.Watch(ctx, options(), func(event *HarnessEvent) { opened <- event.Seq })
	})
	left := make(chan error, 1)
	go func() { left <- leaving.owner.Close() }()
	self.emit(calm, 1)
	self.expect("while others open and close", going, 3)
	select {
	case err := <-watched:
		t.Fatalf("a view opened before the answer: %v", err)
	case <-left:
		t.Fatal("a view closed before the answer")
	case err := <-stopped:
		t.Fatalf("an answer before the device gave it: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	release()
	for what, ended := range map[string]chan error{"the call": stopped, "the view that opened": watched, "the view that closed": left} {
		if err := self.end(what, ended); err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
	self.emit(calm, 1)
	self.expect("after the answer", going, 4)
	self.expect("the view that asked", asking, 1, 2, 3, 4)
}

// A device needs ten seconds to answer a Stop. All that time the text of another agent comes in, without a gap of two
// seconds, and none of it is lost or shown twice as the answer arrives between.
func TestHarnessRemoteTextGoesOnWhileAStopWaits(t *testing.T) {
	const wait = 10 * time.Second
	self := newTestHarnessReconnect(t, 4096)
	for range cap(self.goOn) {
		self.goOn <- struct{}{}
	}
	writing, slow := self.agent("writing"), self.agent("slow")
	owner, err := self.host.acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { owner.Close() })
	type part struct {
		at   time.Time
		text string
	}
	parts := make(chan part, 4096)
	err = owner.Watch(t.Context(), &HarnessWatchOptions{Agents: []string{writing.id.String()}}, func(event *HarnessEvent) {
		if nested := event.AssistantMessageEvent(); nested != nil {
			parts <- part{at: time.Now(), text: nested.Delta}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	release := self.hold()
	begun := time.Now()
	stopped := self.begin(self.stop(owner, slow))
	want := &strings.Builder{}
	write := func() {
		word := fmt.Sprintf("%d ", want.Len())
		want.WriteString(word)
		if err := self.world.server.target.Emit(writing.id, harnessTestDelta(0, word)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	for time.Since(begun) < wait {
		write()
	}
	select {
	case err := <-stopped:
		t.Fatalf("an answer before the device gave it: %v", err)
	default:
	}
	released := time.Now()
	release()
	for time.Since(released) < time.Second {
		write()
	}
	if err := self.end("the Stop", stopped); err != nil {
		t.Errorf("the Stop: %v", err)
	}
	got := &strings.Builder{}
	last := begun
	for got.Len() < want.Len() {
		select {
		case part := <-parts:
			if gap := part.at.Sub(last); testScaled(2*time.Second) < gap {
				t.Errorf("no text for %s, %s after the Stop", gap, last.Sub(begun))
			}
			last = part.at
			got.WriteString(part.text)
		case <-time.After(20 * time.Second):
			t.Fatalf("%d of %d bytes of text came: %v", got.Len(), want.Len(), self.missed(&testHarnessReconnectView{owner: owner}))
		}
	}
	if got.String() != want.String() {
		t.Errorf("the text differs from what was written:\n%s\nwant\n%s", got, want)
	}
	select {
	case part := <-parts:
		t.Errorf("text came again: %q", part.text)
	case <-time.After(200 * time.Millisecond):
	}
}

// Calls to a device reach it in the order in which they were asked, also with a view between them that replaces the link.
func TestHarnessRemoteCallsKeepTheirOrder(t *testing.T) {
	self := newTestHarnessReconnect(t, 16)
	for range cap(self.goOn) {
		self.goOn <- struct{}{}
	}
	calm := self.agent("calm")
	options := &HarnessWatchOptions{Agents: []string{calm.id.String()}}
	asking := self.watch(options)
	reached := make(chan int, 16)
	agents := []*harnessAgent{}
	for i := range 8 {
		agent := self.agent(fmt.Sprintf("agent %d", i))
		func() {
			agent.stateLock.Lock()
			defer agent.stateLock.Unlock()
			agent.cancelRun = func() { reached <- i }
		}()
		agents = append(agents, agent)
	}
	opening, err := self.host.acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { opening.Close() })
	release := self.hold()
	ended := []chan error{}
	for i, agent := range agents {
		if i == 3 {
			ended = append(ended, self.begin(func(ctx context.Context) error {
				return opening.Watch(ctx, options, func(*HarnessEvent) {})
			}))
		}
		ended = append(ended, self.begin(self.stop(asking.owner, agent)))
	}
	release()
	for i, ended := range ended {
		if err := self.end(fmt.Sprintf("call %d", i), ended); err != nil {
			t.Errorf("call %d: %v", i, err)
		}
	}
	for want := range agents {
		if got := <-reached; got != want {
			t.Fatalf("call %d reached the device as number %d", got, want)
		}
	}
}

// A device that is open and never answers a call loses the connection after the time that a new one has. The call ends then,
// and a view that opened or closed behind it goes on.
func TestHarnessRemoteCallWithoutAnAnswerEnds(t *testing.T) {
	self := newTestHarnessReconnect(t, 16)
	for range cap(self.goOn) {
		self.goOn <- struct{}{}
	}
	calm := self.agent("calm")
	options := func() *HarnessWatchOptions { return &HarnessWatchOptions{Agents: []string{calm.id.String()}} }
	asking, going, leaving := self.watch(options()), self.watch(options()), self.watch(options())
	setLimit := func(limit time.Duration) {
		self.host.lock.Lock()
		defer self.host.lock.Unlock()
		self.host.core.settings.Ssh.EvidenceTimeout = limit
	}
	limit := self.host.core.settings.Ssh.EvidenceTimeout
	setLimit(200 * time.Millisecond)
	device := self.world.server.target
	// nothing that needs the device's state is answered
	device.stateLock.Lock()
	stopped, left := make(chan error, 1), make(chan error, 1)
	go func() { stopped <- self.stop(asking.owner, calm)(t.Context()) }()
	time.Sleep(20 * time.Millisecond)
	go func() { left <- leaving.owner.Close() }()
	ends := map[string]chan error{"the call": stopped, "the view that closed": left}
	errs := map[string]error{}
	for what, ended := range ends {
		select {
		case errs[what] = <-ended:
		case <-time.After(20 * time.Second):
		}
	}
	device.stateLock.Unlock()
	if len(errs) != len(ends) || !errors.Is(errs["the call"], ErrHarnessRpcClosed) || errs["the view that closed"] != nil {
		t.Fatalf("a call that isn't answered, and a view that closed behind it: %v", errs)
	}
	setLimit(limit)
	// the link is opened again by itself, and the views go on
	self.emit(calm, 1)
	self.expect("after it", going, 1)
	deadline := time.Now().Add(20 * time.Second)
	for self.stop(asking.owner, calm)(t.Context()) != nil {
		if time.Now().After(deadline) {
			t.Fatal("no call after it")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
