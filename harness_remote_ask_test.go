//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"
)

// An answer counts for the view and the link that it was asked with. Once the view is closed, or the link is another one, it
// is dropped.
func TestHarnessRemoteAnswerOfAnotherLinkIsDropped(t *testing.T) {
	for name, move := range map[string]func(self *testHarnessReconnect, owner *HarnessManagement, end func()){
		"the link broke": func(self *testHarnessReconnect, owner *HarnessManagement, end func()) {
			link := self.link()
			link.Close()
			evsTestAwait(self.t, "another link", func() bool { return self.link() != nil && self.link() != link })
		},
		"the view ended": func(self *testHarnessReconnect, owner *HarnessManagement, end func()) { end() },
		"the device was left": func(self *testHarnessReconnect, owner *HarnessManagement, end func()) {
			self.host.lock.Lock()
			defer self.host.lock.Unlock()
			self.host.shutdownWithLock()
		},
	} {
		self := newTestHarnessReconnect(t, 16)
		for range cap(self.goOn) {
			self.goOn <- struct{}{}
		}
		calm := self.agent("calm")
		life, end := context.WithCancel(t.Context())
		owner, err := self.host.acquire(life)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := owner.Watch(life, &HarnessWatchOptions{Agents: []string{calm.id.String()}}, func(*HarnessEvent) {}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		isAsked := false
		err = owner.ask(t.Context(), time.Minute, func(context.Context, *HarnessRemoteSession) error {
			isAsked = true
			move(self, owner, end)
			return nil
		})
		if !isAsked || err == nil {
			t.Errorf("%s: asked %t, and the answer counted: %v", name, isAsked, err)
		}
		owner.Close()
		end()
	}
}

// Two views of one device, neither of which has a call under way.
func newTestHarnessLeaving(t *testing.T) (self *testHarnessReconnect, calm *harnessAgent, asking, last *testHarnessReconnectView) {
	t.Helper()
	self = newTestHarnessReconnect(t, 16)
	for range cap(self.goOn) {
		self.goOn <- struct{}{}
	}
	calm = self.agent("calm")
	options := func() *HarnessWatchOptions { return &HarnessWatchOptions{Agents: []string{calm.id.String()}} }
	return self, calm, self.watch(options()), self.watch(options())
}

// Fails where leave waits for a call or a dial, which takes longer than this.
func (self *testHarnessReconnect) atOnce(what string, leave func()) {
	self.t.Helper()
	left := make(chan struct{})
	go func() {
		defer close(left)
		leave()
	}()
	select {
	case <-left:
	case <-time.After(testScaled(5 * time.Second)):
		self.t.Fatalf("%s waited", what)
	}
}

func (self *testHarnessReconnect) wantGone() {
	self.t.Helper()
	self.host.lock.Lock()
	defer self.host.lock.Unlock()
	if self.host.grant != nil || self.host.link != nil || len(self.host.owners) != 0 || self.host.retry != nil {
		self.t.Fatal("the link or its rights are kept")
	}
}

// Who closes a page waits for no call that the device doesn't answer. One that closes beside others cuts off nobody's call, and the last
// one ends the link and its rights at once, and its own call.
func TestHarnessRemoteCloseWaitsForNoCall(t *testing.T) {
	self, calm, asking, last := newTestHarnessLeaving(t)
	device := self.world.server.target
	device.stateLock.Lock()
	unlock := sync.OnceFunc(device.stateLock.Unlock)
	defer unlock()
	link := self.link()
	stopped := self.begin(self.stop(asking.owner, calm))
	self.awaitCall()
	self.atOnce("the view that asked", func() { asking.owner.Close() })
	self.atOnce("the host that lets it go", func() { <-asking.owner.gone })
	select {
	case <-link.closed:
		t.Error("a view that closed beside others cut off the call")
	default:
	}
	own := self.begin(self.stop(last.owner, calm))
	self.atOnce("the last view", func() { last.owner.Close() })
	for what, ended := range map[string]chan error{"the call": stopped, "the last view's own": own} {
		if err := self.end(what, ended); err == nil {
			t.Errorf("%s was answered", what)
		}
	}
	unlock()
	self.wantGone()
}

// Who closes a page waits for no link that is being opened again.
func TestHarnessRemoteCloseWaitsForNoDial(t *testing.T) {
	self, _, asking, last := newTestHarnessLeaving(t)
	self.drop(func() {
		self.atOnce("a view", func() { asking.owner.Close() })
		self.atOnce("the last view", func() { last.owner.Close() })
		self.wantGone()
	})
}

// Nor does who signs out.
func TestHarnessRemoteSignOutWaitsForNoDial(t *testing.T) {
	self, _, _, last := newTestHarnessLeaving(t)
	self.host.table = &harnessManagementTable{hosts: map[harnessManagementKey]*harnessManagementHost{{name: self.host.name}: self.host}}
	self.drop(func() {
		self.atOnce("signing out", self.host.table.close)
		self.wantGone()
		self.atOnce("a view after it", func() { last.owner.Close() })
	})
}

// A view that opens in the moment in which the last one closes has a link of its own rights, and the closed one gets nothing more.
func TestHarnessRemoteOpenAsTheLastViewCloses(t *testing.T) {
	self, calm, asking, last := newTestHarnessLeaving(t)
	asking.owner.Close()
	// between the end of the last view's rights and the moment when the host lets it go
	last.owner.isClosed.Store(true)
	self.host.views.remove()
	next := self.watch(&HarnessWatchOptions{Agents: []string{calm.id.String()}})
	self.emit(calm, 1)
	self.expect("the next view", next, 1)
	select {
	case <-last.owner.gone:
	default:
		t.Error("the closed view is kept")
	}
	if 0 < len(last.seqs) {
		t.Error("a closed view got an event")
	}
}

// A view gets no event once it is closed. The others go on, on a subscription of only what they watch.
func TestHarnessRemoteOthersGoOnAfterAClose(t *testing.T) {
	self, calm, asking, last := newTestHarnessLeaving(t)
	self.emit(calm, 1)
	self.expect("before it", asking, 1)
	self.expect("before it", last, 1)
	busy := self.agent("busy")
	wide := self.watch(&HarnessWatchOptions{Agents: []string{busy.id.String()}})
	wide.owner.Close()
	asking.owner.Close()
	self.emit(calm, 2)
	self.expect("the other view", last, 2, 3)
	if err := self.missed(last); err != nil || 0 < len(asking.seqs) || 0 < len(wide.seqs) {
		t.Fatalf("%v, %d and %d events after the close", err, len(asking.seqs), len(wide.seqs))
	}
	evsTestAwait(t, "the subscription of what the last one watches", func() bool {
		self.host.lock.Lock()
		defer self.host.lock.Unlock()
		return !self.host.isWide && len(self.host.owners) == 1 && self.host.watched != nil
	})
}

// A device takes two minutes to start an agent. A Stop for another one there, asked for after a second, isn't refused: it arrives as the
// first call after the start. The same where the start isn't answered at all, which ends the link.
func TestHarnessRemoteStopWaitsForALaunch(t *testing.T) {
	for name, isAnswered := range map[string]bool{"the start is answered": true, "it never is": false} {
		self := newTestHarnessReconnect(t, 16)
		clock := newHarnessTestClock()
		self.host.core.clock = clock
		for range cap(self.goOn) {
			self.goOn <- struct{}{}
		}
		working := self.agent("working")
		reached := make(chan struct{}, 1)
		func() {
			working.stateLock.Lock()
			defer working.stateLock.Unlock()
			working.cancelRun = func() { reached <- struct{}{} }
		}()
		options := &HarnessWatchOptions{Agents: []string{working.id.String()}}
		starting, person := self.watch(options), self.watch(options)
		start := self.host.core.settings.Ssh.RemoteHarnessStartTimeout

		asked, answer := make(chan struct{}), make(chan struct{})
		started := self.begin(func(ctx context.Context) error {
			return starting.owner.ask(ctx, start, func(ctx context.Context, link *HarnessRemoteSession) error {
				close(asked)
				select {
				case <-answer:
					_, err := link.ManagedAgents(ctx)
					return err
				case <-ctx.Done():
					// as a call that was sent and isn't answered
					link.Close()
					return ctx.Err()
				}
			})
		})
		self.atOnce(name+": the start's call", func() { <-asked })
		clock.Advance(time.Second)
		stopped := self.begin(self.stop(person.owner, working))
		clock.Advance(2*time.Minute - time.Second)
		listed := self.begin(func(ctx context.Context) error {
			_, err := person.owner.Agents(ctx)
			return err
		})
		if waiting := self.waiting(); len(waiting) != 2 || !waiting[0].isStop || len(stopped) != 0 || len(reached) != 0 {
			t.Fatalf("%s: %d calls wait behind the start, the Stop ended %d times and arrived %d times", name, len(waiting), len(stopped), len(reached))
		}
		if isAnswered {
			close(answer)
		} else {
			// a call without a person who waits for it gives up in its time
			clock.Advance(time.Minute)
			if err := self.end(name+": the list", listed); err == nil {
				t.Errorf("%s: the list was read", name)
			}
			clock.Advance(start)
		}
		if err := self.end(name+": the start", started); (err == nil) != isAnswered {
			t.Errorf("%s: the start: %v", name, err)
		}
		if err := self.end(name+": the Stop", stopped); err != nil || len(reached) != 1 {
			t.Errorf("%s: the Stop: %v, arrived %d times", name, err, len(reached))
		}
		if isAnswered {
			if err := self.end(name+": the list", listed); err != nil {
				t.Errorf("%s: the list: %v", name, err)
			}
		}
	}
}

// The line for a link: first come, first served, and a Stop goes ahead of all but another Stop and what its agent was told before.
func TestHarnessLinkTurns(t *testing.T) {
	a, b := NewId(), NewId()
	names := map[*harnessLinkTurn]string{}
	turns := &harnessLinkTurns{}
	line := func() (order []string) {
		for _, turn := range turns.waiting {
			order = append(order, names[turn])
		}
		return order
	}
	enter := func(name string, turn *harnessLinkTurn) *harnessLinkTurn {
		names[turn] = name
		turns.enter(turn)
		return turn
	}
	isReady := func(turn *harnessLinkTurn) bool {
		select {
		case <-turn.ready:
			return true
		default:
			return false
		}
	}
	first := enter("start", &harnessLinkTurn{})
	list := enter("list", &harnessLinkTurn{})
	enter("prompt a", &harnessLinkTurn{agent: a})
	watch := enter("watch", &harnessLinkTurn{})
	enter("prompt b", &harnessLinkTurn{agent: b})
	stopA := enter("stop a", &harnessLinkTurn{agent: a, isStop: true})
	enter("stop b", &harnessLinkTurn{agent: b, isStop: true})
	enter("stop a again", &harnessLinkTurn{agent: a, isStop: true})
	enter("prompt a again", &harnessLinkTurn{agent: a})
	want := []string{"list", "prompt a", "stop a", "watch", "prompt b", "stop b", "stop a again", "prompt a again"}
	if !isReady(first) || isReady(list) || !slices.Equal(line(), want) {
		t.Fatalf("%v", line())
	}
	other := &harnessLinkTurns{}
	other.enter(&harnessLinkTurn{})
	behind, stop := &harnessLinkTurn{agent: b}, &harnessLinkTurn{agent: a, isStop: true}
	other.enter(behind)
	other.enter(stop)
	if other.next(); !isReady(stop) || isReady(behind) {
		t.Fatal("a Stop behind what another agent is told")
	}

	turns.leave(watch)
	turns.next()
	// one that gives up as its turn comes passes it on
	if turns.leave(list); isReady(stopA) || !slices.Equal(line(), []string{"stop a", "prompt b", "stop b", "stop a again", "prompt a again"}) {
		t.Fatalf("%v", line())
	}
	for range 6 {
		turns.next()
	}
	if last := enter("last", &harnessLinkTurn{}); !isReady(last) || last.hasWaited {
		t.Fatal("the link isn't free")
	}
}

// A person who leaves takes the Stop out of the line.
func TestHarnessRemoteStopEndsWithThePerson(t *testing.T) {
	host := &harnessManagementHost{core: &Sidecar{settings: &SidecarSettings{Ssh: DefaultSshSettings()}}}
	host.turns.enter(&harnessLinkTurn{})
	ctx, leave := context.WithCancel(t.Context())
	// the person leaves as the Stop waits
	waiting := &testHarnessWaitedContext{Context: ctx, waited: leave}
	if _, ok := host.turn(waiting, &harnessLinkTurn{isStop: true}); ok || len(host.turns.waiting) != 0 {
		t.Fatal("the Stop is still in the line")
	}
	host.turns.next()
	if end, ok := host.turn(t.Context(), &harnessLinkTurn{limit: time.Minute}); !ok {
		t.Fatal("the link isn't free")
	} else {
		end()
	}
}
