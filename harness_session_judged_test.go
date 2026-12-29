//go:build !ios_extension && !sidecar_http && !js && !sidecar_page

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Holds a lease at one of its own checks, between what the store answered and what the lease makes of it.
type sessionHeldTestCheck struct {
	// one for the check that is held, and what lets it go on
	reached chan struct{}
	resume  chan struct{}

	stateLock sync.Mutex
	// the check that is held is this many on, 0 for none
	next int
}

// Holds the count-th check from here on.
func (self *sessionHeldTestCheck) hold(count int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.next = count
}

// One check, held where it is the one the test named.
func (self *sessionHeldTestCheck) pass(ctx context.Context) {
	held := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.next == 0 {
			return false
		}
		self.next -= 1
		return self.next == 0
	}()
	if !held {
		return
	}
	select {
	case self.reached <- struct{}{}:
	case <-ctx.Done():
		return
	}
	select {
	case <-self.resume:
	case <-ctx.Done():
	}
}

// Waits for the check that is held, does meanwhile, ends the time of the check's operation, and lets the check go on.
func (self *sessionHeldTestCheck) outlast(t *testing.T, ctx context.Context, clock *harnessTestClock, timeout time.Duration, meanwhile func()) {
	t.Helper()
	select {
	case <-self.reached:
	case <-ctx.Done():
		t.Fatal("the lease made no such check")
	}
	meanwhile()
	clock.Advance(timeout)
	select {
	case self.resume <- struct{}{}:
	case <-ctx.Done():
		t.Fatal("the check did not go on")
	}
}

// QD-2094, QD-2166. The time of a renewal can end after the store answered for the claim and before the lease judged the
// answer, or before it wrote the claim, as on a busy device, or while an attached session's harness is asked in the same
// time. That says nothing of the claim, so the next renewal decides. It was taken for a lost claim and ended the run. The
// claim's own term still ends the run where no renewal is in time, and another device's claim ends it at once.
func TestSessionClaimOutlivesATimeThatEndsPastItsRead(t *testing.T) {
	testSessionClaimPastItsRead(t, false)
}

// The same for a session attached from another harness, which is asked whether it still stands in the same time.
func TestAttachedSessionClaimOutlivesATimeThatEndsPastItsRead(t *testing.T) {
	testSessionClaimPastItsRead(t, true)
}

// Ends the time of a claim's check at each place past its read, and follows the lease from there.
func testSessionClaimPastItsRead(t *testing.T, attached bool) {
	t.Helper()
	for check, at := range []string{"the answer is judged", "the claim is written"} {
		for _, then := range []string{"renewed", "used", "the term ends", "taken"} {
			runId := NewId()
			writer, claims, second := testSessionClaimPair(t, runId)
			clock, settings := claims.clock.(*harnessTestClock), claims.settings
			ctx, cancel := context.WithTimeout(t.Context(), testScaled(10*time.Second))
			defer cancel()
			held := &sessionHeldTestCheck{reached: make(chan struct{}), resume: make(chan struct{})}
			vault, err := claims.open()
			if err != nil {
				t.Fatal(err)
			}
			peer, err := second.open()
			if err != nil {
				t.Fatal(err)
			}
			if attached {
				writer.server.know("session-claims/attached/" + runId.String())
				bound, other := *vault, *peer
				bound.attached = func(operation context.Context) bool {
					held.pass(ctx)
					return operation.Err() == nil
				}
				other.attached = func(context.Context) bool { return true }
				vault, peer = &bound, &other
			} else {
				vault.admitted = func(write bool) bool {
					if write {
						held.pass(ctx)
					}
					return true
				}
			}
			lease, err := claims.acquireIn(ctx, runId, vault)
			if err != nil {
				t.Fatal(err)
			}
			defer lease.release()
			version, begun := lease.version, clock.Now()
			ends := begun.Add(settings.SessionClaimDuration)
			awaitSessionExpiryTimer(t, ctx, clock, begun.Add(settings.SessionClaimRenewAfter))

			if then == "used" {
				// a use of the lease alone, which writes nothing
				verified := make(chan bool, 1)
				held.hold(1)
				go func() { verified <- lease.verify(ctx) }()
				held.outlast(t, ctx, clock, settings.SessionClaimTimeout, func() {})
				if <-verified {
					t.Fatal("a claim whose check had no time left was proven")
				}
				if lease.ctx.Err() != nil || !lease.verify(ctx) {
					t.Fatalf("a use whose time ended ended the lease, attached %t", attached)
				}
				continue
			}

			// one renewal whose time ends there, and what the lease then waits for
			late := func(renewal time.Time) {
				t.Helper()
				held.hold(1 + check)
				clock.Advance(renewal.Sub(clock.Now()))
				held.outlast(t, ctx, clock, settings.SessionClaimTimeout, func() {
					if then != "taken" {
						return
					}
					// past the renewal's own read, which so still found this device's claim
					claim := lease.claim
					claim.Holder, claim.LeaseId = peer.device, NewId()
					if _, err := peer.write(ctx, claim, version, second.settings); err != nil {
						t.Fatalf("another device's claim: %v", err)
					}
				})
				again := clock.Now().Add(settings.SessionClaimTimeout)
				awaitTestState(t, "the renewal ends", func() bool {
					clock.stateLock.Lock()
					defer clock.stateLock.Unlock()
					for _, timer := range clock.timers {
						if timer.at.Equal(again) {
							return true
						}
					}
					return lease.ctx.Err() != nil
				})
				if lease.ctx.Err() != nil || !lease.live() {
					t.Fatalf("a renewal whose time ended as %s ended the lease within its term, attached %t", at, attached)
				}
			}
			renewal := begun.Add(settings.SessionClaimRenewAfter)
			late(renewal)
			switch then {
			case "renewed":
				clock.Advance(settings.SessionClaimTimeout)
				awaitSessionClaimRenewal(t, ctx, lease, version)
			case "taken":
				clock.Advance(settings.SessionClaimTimeout)
				awaitTestState(t, "the lease ends", func() bool { return lease.ctx.Err() != nil })
				if !clock.Now().Before(ends) || lease.version != version {
					t.Fatal("a session that another device took was held on to")
				}
			case "the term ends":
				for renewal = clock.Now().Add(settings.SessionClaimTimeout); renewal.Add(settings.SessionClaimTimeout).Before(ends); renewal = clock.Now().Add(settings.SessionClaimTimeout) {
					late(renewal)
				}
				clock.Advance(ends.Sub(clock.Now()))
				if lease.live() {
					t.Fatal("renewals that were never in time kept the lease past its term")
				}
			}
			if then == "renewed" {
				continue
			}
			select {
			case <-lease.done:
			case <-ctx.Done():
				t.Fatal("a lease that is over still renews")
			}
		}
	}
}

// QD-2094. The store is not even asked where api gives this device no token for it, as while api restarts when the token
// that was kept is due for a new one. That refuses nothing, so the renewal is asked again within the term. It was taken
// for the store's refusal and ended the run. A device that api refuses for good still loses its session.
func TestSessionClaimOutlivesAnApiThatGivesNoToken(t *testing.T) {
	for _, api := range []struct {
		err   error
		final bool
	}{
		{err: &SidecarApiError{Status: http.StatusServiceUnavailable}},
		{err: &SidecarApiError{Status: http.StatusTooManyRequests}},
		{err: errors.New("no answer")},
		{err: &SidecarApiError{Status: http.StatusBadRequest, Code: "invalid_grant"}, final: true},
		{err: ErrSidecarServiceTokenNoClient, final: true},
	} {
		runId := NewId()
		writer, claims, _ := testSessionClaimPair(t, runId)
		var down atomic.Bool
		var asked atomic.Int64
		token := writer.test.client.http.serviceToken
		writer.test.client.http.serviceToken = func(ctx context.Context, resource string, scopes []string) (string, error) {
			if down.Load() {
				asked.Add(1)
				return "", api.err
			}
			return token(ctx, resource, scopes)
		}
		ctx, cancel := context.WithTimeout(t.Context(), testScaled(10*time.Second))
		defer cancel()
		lease, err := claims.acquire(ctx, runId)
		if err != nil {
			t.Fatal(err)
		}
		defer lease.release()
		down.Store(true)
		err = lease.renew()
		if asked.Load() == 0 || !errors.Is(err, ErrSessionClaimUnavailable) || errors.Is(err, errSessionClaimUnanswered) == api.final {
			t.Fatalf("a renewal for which api gave no token, %v: %v", api.err, err)
		}
		if lease.verify(ctx) || (lease.ctx.Err() != nil) != api.final {
			t.Fatalf("a use of the lease for which api gave no token, %v: it ended %t", api.err, lease.ctx.Err() != nil)
		}
		down.Store(false)
		if api.final {
			continue
		}
		if err := lease.renew(); err != nil || !lease.verify(ctx) {
			t.Fatal("the claim was not renewed once api gave tokens again", err)
		}
	}
}

// TMPL-15. An agent that closes delivers its own listeners only the work that is left, and may drop its last event. The
// views of a person take none from the agent: a listener of the Harness, as the app and the page have, and the log that
// `ur harness` and an attached terminal read. One that is still at an earlier event as the agent closes reads the run's
// end and its reason all the same.
func TestSessionClaimThatEndsReachesEachView(t *testing.T) {
	owner, agent, peer := testSessionClaimSidecar(t)
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(10*time.Second))
	defer cancel()
	harness, router := agent.harness, agent.harness.router.(*harnessScriptedRouter)
	view := harness.viewLog()
	clock, settings := agent.lease.claims.clock.(*harnessTestClock), agent.lease.claims.settings
	closed, reasons := make(chan struct{}), make(chan string, 1)
	defer harness.Subscribe(func(event *HarnessEvent) {
		select {
		case <-closed:
		case <-ctx.Done():
			return
		}
		if event.Type == HarnessEventAgentSettled {
			var reason string
			event.Decode("errorMessage", &reason)
			reasons <- reason
		}
	})()
	call := harnessTextCall("reply")
	call.release = make(chan struct{})
	router.script(call)
	if err := agent.Prompt(ctx, "work", nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-router.called:
	case <-ctx.Done():
		t.Fatal("the model was not called")
	}
	// another device takes the session while this one sleeps
	if _, err := peer.acquire(ctx, agent.run.Id()); !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatal("the session was taken at once", err)
	}
	clock.Sleep(settings.SessionClaimDuration)
	peer.clock.(*harnessTestClock).Advance(peer.settings.SessionClaimDuration)
	successor, err := peer.acquire(ctx, agent.run.Id())
	if err != nil {
		t.Fatal(err)
	}
	defer successor.release()
	owner.CheckClock()
	var read *harnessViewRead
	awaitTestState(t, "the agent closes", func() bool {
		read = view.read(agent.id, 0, settings.DaemonViewEventCount, 1<<20)
		return read.closed
	})
	close(closed)
	select {
	case reason := <-reasons:
		if reason != harnessStopUnclaimed {
			t.Fatalf("a listener of the Harness reads that the run ended for %q", reason)
		}
	case <-ctx.Done():
		t.Fatal("a listener of the Harness never read that the run ended")
	}
	shown := ""
	for _, raw := range read.events {
		event := &HarnessEvent{}
		if err := event.UnmarshalJSON(raw); err != nil {
			t.Fatal(err)
		}
		if event.Type == HarnessEventAgentSettled {
			event.Decode("errorMessage", &shown)
		}
	}
	if shown != harnessStopUnclaimed {
		t.Fatalf("the view log says that the run ended for %q", shown)
	}
}
