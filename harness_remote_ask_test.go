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
			self.host.lock.Lock()
			link := self.host.link
			self.host.lock.Unlock()
			link.Close()
			for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(time.Millisecond) {
				self.host.lock.Lock()
				isReplaced := self.host.link != nil && self.host.link != link
				self.host.lock.Unlock()
				if isReplaced {
					return
				}
				if time.Now().After(deadline) {
					self.t.Fatal("no other link")
				}
			}
		},
		"the view ended": func(self *testHarnessReconnect, owner *HarnessManagement, end func()) { end() },
		"the device was left": func(self *testHarnessReconnect, owner *HarnessManagement, end func()) {
			self.host.lock.Lock()
			defer self.host.lock.Unlock()
			self.host.shutdownWithLock()
		},
	} {
		t.Run(name, func(t *testing.T) {
			self := newTestHarnessReconnect(t, 16)
			for range cap(self.goOn) {
				self.goOn <- struct{}{}
			}
			calm := self.agent("calm")
			life, end := context.WithCancel(t.Context())
			defer end()
			owner, err := self.host.acquire(life)
			if err != nil {
				t.Fatal(err)
			}
			defer owner.Close()
			if err := owner.Watch(life, &HarnessWatchOptions{Agents: []string{calm.id.String()}}, func(*HarnessEvent) {}); err != nil {
				t.Fatal(err)
			}
			isAsked := false
			err = owner.ask(t.Context(), time.Minute, func(context.Context, *HarnessRemoteSession) error {
				isAsked = true
				move(self, owner, end)
				return nil
			})
			if !isAsked || err == nil {
				t.Errorf("asked %t, and the answer counted: %v", isAsked, err)
			}
		})
	}
}

// Who closes a page or signs out waits for nobody: neither for a call that the device doesn't answer, nor for a link that is being
// opened again. A view gets no event once it is closed, and with the last one the link and its rights are gone.
func TestHarnessRemoteCloseWaitsForNobody(t *testing.T) {
	const atOnce = 5 * time.Second
	open := func(t *testing.T) (self *testHarnessReconnect, calm *harnessAgent, asking, last *testHarnessReconnectView) {
		self = newTestHarnessReconnect(t, 16)
		for range cap(self.goOn) {
			self.goOn <- struct{}{}
		}
		calm = self.agent("calm")
		options := func() *HarnessWatchOptions { return &HarnessWatchOptions{Agents: []string{calm.id.String()}} }
		return self, calm, self.watch(options()), self.watch(options())
	}
	within := func(t *testing.T, what string, leave func()) {
		t.Helper()
		left := make(chan struct{})
		go func() {
			defer close(left)
			leave()
		}()
		select {
		case <-left:
		case <-time.After(atOnce):
			t.Fatalf("%s waited", what)
		}
	}
	wantGone := func(self *testHarnessReconnect) {
		self.t.Helper()
		self.host.lock.Lock()
		defer self.host.lock.Unlock()
		if self.host.grant != nil || self.host.link != nil || len(self.host.owners) != 0 || self.host.retry != nil {
			self.t.Fatal("the link or its rights are kept")
		}
	}

	t.Run("a call isn't answered", func(t *testing.T) {
		self, calm, asking, last := open(t)
		device := self.world.server.target
		device.stateLock.Lock()
		unlock := sync.OnceFunc(device.stateLock.Unlock)
		defer unlock()
		stopped := self.begin(self.stop(asking.owner, calm))
		within(t, "the view that asked", func() { asking.owner.Close() })
		select {
		case err := <-stopped:
			t.Errorf("a view that closed beside others cut off the call: %v", err)
		case <-time.After(50 * time.Millisecond):
		}
		own := self.begin(self.stop(last.owner, calm))
		within(t, "the last view", func() { last.owner.Close() })
		for what, ended := range map[string]chan error{"the call": stopped, "the last view's own": own} {
			select {
			case err := <-ended:
				if err == nil {
					t.Errorf("%s was answered", what)
				}
			case <-time.After(atOnce):
				t.Errorf("%s goes on", what)
			}
		}
		unlock()
		wantGone(self)
	})
	t.Run("the link is being opened again", func(t *testing.T) {
		self, _, asking, last := open(t)
		self.drop(func() {
			within(t, "a view", func() { asking.owner.Close() })
			within(t, "the last view", func() { last.owner.Close() })
			wantGone(self)
		})
	})
	t.Run("the person signs out", func(t *testing.T) {
		self, _, _, last := open(t)
		self.host.table = &harnessManagementTable{hosts: map[harnessManagementKey]*harnessManagementHost{{name: self.host.name}: self.host}}
		self.drop(func() {
			within(t, "signing out", self.host.table.close)
			wantGone(self)
			within(t, "a view after it", func() { last.owner.Close() })
		})
	})
	t.Run("a view opens as the last one closes", func(t *testing.T) {
		self, calm, asking, last := open(t)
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
	})
	t.Run("no event comes after it, and the others go on", func(t *testing.T) {
		self, calm, asking, last := open(t)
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
		// the subscription is only what the last one watches
		for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(time.Millisecond) {
			self.host.lock.Lock()
			isDone := !self.host.isWide && len(self.host.owners) == 1 && self.host.watched != nil
			self.host.lock.Unlock()
			if isDone {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the subscription wasn't narrowed")
			}
		}
	})
}

// A device takes two minutes to start an agent. A Stop for another one there, asked for after a second, isn't refused: it arrives as the
// first call after the start. The same where the start isn't answered at all, which ends the link.
func TestHarnessRemoteStopWaitsForALaunch(t *testing.T) {
	for name, isAnswered := range map[string]bool{"the start is answered": true, "it never is": false} {
		t.Run(name, func(t *testing.T) {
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

			answer := make(chan struct{})
			started := self.begin(func(ctx context.Context) error {
				return starting.owner.ask(ctx, start, func(ctx context.Context, link *HarnessRemoteSession) error {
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
			clock.Advance(time.Second)
			stopped := self.begin(self.stop(person.owner, working))
			clock.Advance(2*time.Minute - time.Second)
			listed := self.begin(func(ctx context.Context) error {
				_, err := person.owner.Agents(ctx)
				return err
			})
			select {
			case err := <-stopped:
				t.Fatalf("the Stop ended behind the start: %v", err)
			case <-reached:
				t.Fatal("the Stop overtook the start")
			case <-time.After(50 * time.Millisecond):
			}
			if isAnswered {
				close(answer)
			} else {
				// a call without a person who waits for it gives up in its time
				clock.Advance(time.Minute)
				if err := self.end("the list", listed); err == nil {
					t.Error("the list was read")
				}
				clock.Advance(start)
			}
			if err := self.end("the start", started); (err == nil) != isAnswered {
				t.Errorf("the start: %v", err)
			}
			if err := self.end("the Stop", stopped); err != nil || len(reached) != 1 {
				t.Errorf("the Stop: %v, arrived %d times", err, len(reached))
			}
			if isAnswered {
				if err := self.end("the list", listed); err != nil {
					t.Errorf("the list: %v", err)
				}
			}
		})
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
	ctx, leave := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer leave()
	if _, ok := host.turn(ctx, &harnessLinkTurn{isStop: true}); ok || len(host.turns.waiting) != 0 {
		t.Fatal("the Stop is still in the line")
	}
	host.turns.next()
	if end, ok := host.turn(t.Context(), &harnessLinkTurn{limit: time.Minute}); !ok {
		t.Fatal("the link isn't free")
	} else {
		end()
	}
}
