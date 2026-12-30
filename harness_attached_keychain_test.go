//go:build !js && !ios && !android && !sdk_mobile_bind && !windows && !sidecar_http && !ios_extension && !sidecar_page

package sidecar

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// A device's keychain that a test closes as `ur lock` and a key store that the computer locked close it: the person's
// settings can't be read either, and what asked for them while it was closed got no answer.
type testAttachedKeychain struct {
	stateLock sync.Mutex
	isClosed  bool
	count     uint64
	opened    chan struct{}
}

// Gives holder a keychain of its own, open.
func newTestAttachedKeychain(holder *testAttachedClaimHolder) *testAttachedKeychain {
	keychain := &testAttachedKeychain{opened: make(chan struct{})}
	eligible := holder.host.eligible
	holder.host.eligible = func(ctx context.Context, vault *attachedVault, relay *AttachedHarnessRelay) error {
		if closed, _ := keychain.state(); closed {
			return errAttachedStale
		}
		return eligible(ctx, vault, relay)
	}
	holder.host.keychain = &attachedKeychain{closed: keychain.state, awaitOpen: func(time.Duration) error {
		<-keychain.nextOpen()
		return nil
	}}
	return keychain
}

func (self *testAttachedKeychain) state() (bool, uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.isClosed, self.count
}

// What closes once the keychain is open.
func (self *testAttachedKeychain) nextOpen() chan struct{} {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.opened
}

// Closes it, and ends the claim's lease as its next renewal does then.
func (self *testAttachedKeychain) lock(claim *attachedSessionClaim) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.isClosed, self.count, self.opened = true, self.count+1, make(chan struct{})
	}()
	claim.lease.cancel()
	<-claim.lease.done
}

func (self *testAttachedKeychain) unlock() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.isClosed = false
	close(self.opened)
}

// The host's row of the fixture's session, nil for none.
func (self *testAttachedClaimHolder) row() *attachedHostSession {
	self.host.stateLock.Lock()
	defer self.host.stateLock.Unlock()
	return self.host.sessions["session"]
}

// Sends the holder's open session work from another device of the person.
func (self *testAttachedClaimHolder) ask(t *testing.T, from *testAttachedClaimHolder) *AgentSendResult {
	t.Helper()
	row := self.row().session
	model := row.Models[0]
	sent, err := from.vault.postPerson(t.Context(), "fix", nil, &AgentAttachedRun{Op: "request", Offer: agentCardIdText(self.vault.place.sidecarId) + "/" + row.Session,
		Model: "harness/" + row.Harness + "/" + model.Id, Effort: model.Efforts[0], Task: "read the project", WhenBusy: "queue"})
	if err != nil {
		t.Fatal(err)
	}
	return sent
}

// Hands the holder's open session the work that waits for it.
func (self *testAttachedClaimHolder) take(t *testing.T, when string, want *AgentSendResult) {
	t.Helper()
	task, err := self.host.Next(t.Context(), self.relay, "session", "hook", true)
	if err != nil || task == nil || task.Thread != want.Message.Thread {
		t.Fatalf("%s the session takes %+v, not what was sent to it: %v", when, task, err)
	}
}

// A lock leaves a harness's open session where it is (owner decision 1716). While the keychain is closed the session is
// offered to nobody and takes no task, its events change only what is known of it, and no other session is bound. Once
// it is open, the same registration has its claim again, the offer says how the session stands now, a run whose turn
// ended meanwhile says so, and the task that came meanwhile starts. A claim that ends with no lock still ends the session.
func TestAttachedSessionStaysThroughALock(t *testing.T) {
	ctx := t.Context()
	_, a, b := testAttachedClaimPair(t)
	keychain := newTestAttachedKeychain(a)
	if err := a.host.BindQueue(NewHarnessSessionQueue(nil)); err != nil {
		t.Fatal(err)
	}
	if err := a.host.Observe(ctx, a.relay, a.hook); err != nil {
		t.Fatal(err)
	}
	before := a.row()
	claim := before.claim
	running := a.ask(t, b)
	a.take(t, "before the lock", running)

	keychain.lock(claim)
	event := func(session string, idle bool) error {
		return a.host.Observe(ctx, a.relay, &AttachedHarnessHook{NetworkId: a.hook.NetworkId, Process: a.hook.Process, Binary: a.hook.Binary, Session: session,
			Version: a.hook.Version, Project: a.hook.Project, Permission: "plan", Idle: idle, Locked: true})
	}
	if err := event("session", false); !errors.Is(err, ErrSidecarStoreLocked) {
		t.Fatalf("an event under the lock answers %v", err)
	}
	if err := event("another", true); err == nil {
		t.Fatal("a session was bound under the lock")
	}
	a.host.EndUncaptured(ctx, a.relay, "session", running.Message.Thread)
	if err := event("session", true); !errors.Is(err, ErrSidecarStoreLocked) {
		t.Fatalf("an event under the lock answers %v", err)
	}
	waiting := a.ask(t, b)
	if task, err := a.host.Next(ctx, a.relay, "session", "hook", true); task != nil || err == nil {
		t.Fatalf("a session took %+v under the lock: %v", task, err)
	}
	if row := a.row(); row == nil || row.registration != before.registration || row.session.Permissions != "plan" || !row.session.Idle || a.calls != 1 {
		t.Fatalf("the lock leaves the open session as %+v", row)
	}

	keychain.unlock()
	awaitTestState(t, "the session's claim after the unlock", func() bool {
		row := a.row()
		return row != nil && row.claim != claim && row.claim.lease.live() && a.host.offeredHarness() == "claude"
	})
	row := a.row()
	if row.registration != before.registration || a.calls != 1 || len(a.host.sessions) != 1 {
		t.Fatal("the unlock bound the session a second time")
	}
	offers, err := b.vault.offers(ctx)
	if err != nil || len(offers) != 1 || offers[0].stale || offers[0].session.Permissions != "plan" {
		t.Fatalf("%d offers after the unlock: %v", len(offers), err)
	}
	if err := b.host.Observe(ctx, b.relay, b.hook); !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatalf("another device opens the session: %v", err)
	}
	a.host.pollNewSessions(ctx, row)
	thread, err := b.vault.agents.Thread(ctx, running.RepoId, running.Message.Thread)
	if err != nil {
		t.Fatal(err)
	}
	if card, err := b.vault.card(ctx, thread, nil); err != nil || card.State != "stopped" || card.Stopped != attachedSessionClosed || card.Result != "" {
		t.Fatalf("the run whose turn ended under the lock reads %+v: %v", card, err)
	}
	a.take(t, "after the unlock", waiting)

	row.claim.lease.cancel()
	awaitTestState(t, "the end of the session with its claim", func() bool { return a.row() == nil })
	if with := a.host.offeredHarness(); with != "" {
		t.Fatalf("a session that is over is still offered: %s", with)
	}
}

// Another device that took the session while this one was locked keeps it, also where it has given it up again since.
func TestAttachedSessionTakenWhileLocked(t *testing.T) {
	for _, gaveUp := range []bool{false, true} {
		ctx := t.Context()
		_, a, b := testAttachedClaimPair(t)
		keychain := newTestAttachedKeychain(a)
		if err := a.host.Observe(ctx, a.relay, a.hook); err != nil {
			t.Fatal(err)
		}
		keychain.lock(a.row().claim)
		if err := b.host.Observe(ctx, b.relay, b.hook); !errors.Is(err, ErrSessionClaimHeld) {
			t.Fatal("the lock gave the session away at once", err)
		}
		b.host.claims.clock.(*harnessTestClock).Advance(91 * time.Second)
		if err := b.host.Observe(ctx, b.relay, b.hook); err != nil {
			t.Fatal(err)
		}
		if gaveUp {
			if err := b.host.CloseRelay(ctx, b.relay); err != nil {
				t.Fatal(err)
			}
		}
		if a.row() == nil {
			t.Fatal("the locked device knew before it could read")
		}
		keychain.unlock()
		awaitTestState(t, "the end of a session that another device took", func() bool { return a.row() == nil })
		if with := a.host.offeredHarness(); with != "" {
			t.Fatalf("a session that another device took is still offered: %s", with)
		}
		if !gaveUp && !b.host.holdsSession(ctx, b.vault, b.row()) {
			t.Fatal("the unlock displaced the device that took the session")
		}
	}
}

// Settings that give no answer for a moment say nothing against an open session: it stays, and it is offered again once
// they answer.
func TestAttachedSessionStaysWhileThePolicyIsUnread(t *testing.T) {
	ctx := t.Context()
	_, a, _ := testAttachedClaimPair(t)
	if err := a.host.Observe(ctx, a.relay, a.hook); err != nil {
		t.Fatal(err)
	}
	before, eligible := a.row(), a.host.eligible
	a.host.eligible = func(context.Context, *attachedVault, *AttachedHarnessRelay) error { return ErrGkmNoAnswer }
	event := *a.hook
	event.Start, event.Idle = false, false
	if err := a.host.Observe(ctx, a.relay, &event); err == nil {
		t.Fatal("a session was offered under settings that gave no answer")
	}
	if row := a.row(); row == nil || row.registration != before.registration || !row.claim.lease.live() {
		t.Fatal("settings that gave no answer ended the open session")
	}
	a.host.eligible = eligible
	if err := a.host.Observe(ctx, a.relay, &event); err != nil {
		t.Fatal(err)
	}
	if row := a.row(); row.registration != before.registration || row.session.Idle {
		t.Fatalf("the session is offered as %+v", row.session)
	}
}

// Only a session that is offered counts as an open one: from the offer's own write, and neither after its end, nor once
// its process has gone with no word, nor while its path is off or the network refuses its models.
func TestAttachedOfferedHarness(t *testing.T) {
	for _, c := range []struct {
		ends   string
		change func(a *testAttachedClaimHolder)
	}{
		{ends: "its end", change: func(a *testAttachedClaimHolder) {
			event := *a.hook
			event.Start, event.End = false, true
			a.host.Observe(t.Context(), a.relay, &event)
		}},
		{ends: "its process's end", change: func(a *testAttachedClaimHolder) { a.live.Store(false) }},
		{ends: "its path turned off", change: func(a *testAttachedClaimHolder) {
			for _, path := range a.vault.paths.Paths {
				path.State = "off"
			}
			a.host.stateLock.Lock()
			defer a.host.stateLock.Unlock()
			a.host.publish(t.Context())
		}},
		{ends: "a policy that refuses its models", change: func(a *testAttachedClaimHolder) {
			a.host.eligible = func(context.Context, *attachedVault, *AttachedHarnessRelay) error {
				return &AttachedModelRefusal{binary: "claude", rule: ComputeModelRuleTier}
			}
			a.host.stateLock.Lock()
			defer a.host.stateLock.Unlock()
			a.host.publish(t.Context())
		}},
	} {
		_, a, _ := testAttachedClaimPair(t)
		if with := a.host.offeredHarness(); with != "" {
			t.Fatalf("a host with no session offers one of %s", with)
		}
		if err := a.host.Observe(t.Context(), a.relay, a.hook); err != nil {
			t.Fatal(err)
		}
		if with := a.host.offeredHarness(); with != "claude" {
			t.Fatalf("an offered session counts as %q", with)
		}
		c.change(a)
		if with := a.host.offeredHarness(); with != "" {
			t.Errorf("after %s the session still counts as %s", c.ends, with)
		}
	}
}

// A daemon's keychain stays open over the idle time while a harness's session that it offers is open, and says so in its
// log once, and the session takes a phone's task all that time (owner decision 1716). The ten minutes run from the
// session's end. One whose process died with no word holds the keychain no longer than the next look at it.
func TestKeychainStaysOpenWhileASessionIsOffered(t *testing.T) {
	for _, dies := range []bool{false, true} {
		instance, instanceClock, _ := autoLockInstance(t)
		clock, log := newTokenTestClock(), &testLineLogger{}
		clock.now = instanceClock.now()
		advance := func(by time.Duration) {
			instanceClock.advance(by)
			clock.Advance(by)
		}
		started := startTestDaemon(t, func(settings *DaemonSettings) {
			settings.Clock, settings.Log = clock, log
		})
		deviceInstance, enrollment := newTestEnrolledInstance(t)
		device := newTestRunningSidecar(t, deviceInstance, &enrollment.networkId, testSidecarSettings(newTestSidecarPlatform()))
		_, a, b := testAttachedClaimPair(t)
		device.offeredHarnesses.Add(a.host.offeredHarness)
		if err := started.daemon.AddSidecar(enrollment.networkId, device); err != nil {
			t.Fatal(err)
		}
		if err := a.host.BindQueue(NewHarnessSessionQueue(nil)); err != nil {
			t.Fatal(err)
		}
		if err := a.host.Observe(t.Context(), a.relay, a.hook); err != nil {
			t.Fatal(err)
		}
		started.daemon.ServeKeychain(instance, "")
		for range 2 {
			advance(11 * time.Minute)
			fireTimer(instanceClock)
			awaitHeldOpen(t, instance, instanceClock, "an open session of Claude Code")
		}
		if told := strings.Count(log.text(), "no auto-lock while the daemon is busy: open claude session"); told != 1 {
			t.Errorf("the log says %d times what keeps the keychain open", told)
		}
		if started.daemon.busy() {
			t.Error("the open session keeps the daemon itself busy")
		}
		a.take(t, "after twenty-two minutes", a.ask(t, b))

		if dies {
			a.live.Store(false)
			advance(10 * time.Minute)
			fireTimer(instanceClock)
			awaitState(t, instance, SidecarInstanceLocked)
			continue
		}
		event := *a.hook
		event.Start, event.End = false, true
		// the event is a request of the harness's hook
		answered := started.daemon.answerRequest()
		if err := a.host.Observe(t.Context(), a.relay, &event); err != nil {
			t.Fatal(err)
		}
		answered()
		advance(9 * time.Minute)
		fireTimer(instanceClock)
		if remaining := awaitHeldOpen(t, instance, instanceClock, "the ten minutes after the session's end"); remaining != time.Minute {
			t.Errorf("nine minutes after the session's end the lock waits %v", remaining)
		}
		advance(time.Minute)
		fireTimer(instanceClock)
		awaitState(t, instance, SidecarInstanceLocked)
	}
}

// What a host asks of a device's keychain: closed from the moment the person locks it until the network is read again,
// with each lock counted, so that one that came and went is still seen.
func TestSidecarKeychainClosed(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	device := newTestRunningSidecar(t, instance, &enrollment.networkId, testSidecarSettings(newTestSidecarPlatform()))
	awaitSidecarStatus(t, device, func(status SidecarStatus) bool { return status.State != SidecarStateLocked })
	closed, before := device.keychainClosed()
	if closed {
		t.Fatal("an open keychain reads as closed")
	}
	instance.Lock()
	closed, count := device.keychainClosed()
	if !closed || count == before {
		t.Fatalf("a locked keychain reads as closed %t after %d locks, %d before", closed, count, before)
	}
	awaitSidecarStatus(t, device, func(status SidecarStatus) bool { return status.State == SidecarStateLocked })
	opened := make(chan error, 1)
	go func() { opened <- device.awaitKeychainOpen(RealClock{}, time.Millisecond) }()
	if err := instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	if err := <-opened; err != nil {
		t.Fatal(err)
	}
	if closed, after := device.keychainClosed(); closed || after == before {
		t.Fatalf("after the unlock the keychain reads as closed %t after %d locks", closed, after)
	}
}
