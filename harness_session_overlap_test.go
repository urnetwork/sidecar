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

// A store at another device that can leave requests without an answer, and takes nothing of those.
type sessionSlowTestStore struct {
	handler http.Handler
	// one for each request it leaves without an answer
	asked chan struct{}

	stateLock sync.Mutex
	silent    func(*http.Request) bool
}

func (self *sessionSlowTestStore) ServeHTTP(answer http.ResponseWriter, request *http.Request) {
	self.stateLock.Lock()
	silent := self.silent
	self.stateLock.Unlock()
	if silent == nil || !silent(request) {
		self.handler.ServeHTTP(answer, request)
		return
	}
	select {
	case self.asked <- struct{}{}:
	case <-request.Context().Done():
	}
	<-request.Context().Done()
}

// Names the requests it leaves without an answer from here on, nil for none.
func (self *sessionSlowTestStore) silence(silent func(*http.Request) bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.silent = silent
}

// Waits for the next request that is left without an answer.
func (self *sessionSlowTestStore) awaitAsked(t *testing.T, ctx context.Context) {
	t.Helper()
	select {
	case <-self.asked:
	case <-ctx.Done():
		t.Fatal("the store was not asked")
	}
}

// QD-2094. The time of a renewal can end after the device that holds the store answered a part of it: the read of the
// claim, or the first tries of the read or of the write, which the vault's other writers overtook. That device is slow and
// not away, and another one that reaches it can see the claim lapse. So the lease keeps its term and ends with it. It went
// on without a term, as under an absent holder, and two devices held one session.
func TestSessionClaimHolderThatAnswersInPartKeepsItsTerm(t *testing.T) {
	for _, answered := range []string{"the claim's read", "nothing after the claim's read", "a plan that others overtook", "a read that others overtook"} {
		writer := newEvsQueueTestWriter(t)
		hold := &evsTestHold{handler: writer.server}
		store := &sessionSlowTestStore{handler: hold, asked: make(chan struct{})}
		writer.holder.next = &evsTestTransport{handler: store}
		client := writer.test.client
		client.settings.ReadStaleRetryCount = DefaultEvsSettings().ReadStaleRetryCount
		runId := NewId()
		claims, second := testSessionClaimPairOn(t, writer.evsTestWriter, runId)
		clock, settings := claims.clock.(*harnessTestClock), claims.settings
		// a renewal is asked again as soon whether its holder counts as away or not
		settings.SessionClaimTimeout, settings.SessionClaimRenewAfter = 8*time.Second, 8*time.Second
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		var others atomic.Bool
		var plans atomic.Int64
		planned := make(chan struct{})
		client.SetWritePlanHook(func(renewal context.Context, plan *EvsWritePlan) error {
			if !others.Load() {
				return nil
			}
			if plans.Add(1)%2 == 1 {
				return errEvsIndexMoved
			}
			select {
			case planned <- struct{}{}:
			case <-renewal.Done():
			}
			<-renewal.Done()
			return renewal.Err()
		})
		defer client.SetWritePlanHook(nil)

		lease, err := claims.acquire(ctx, runId)
		if err != nil {
			t.Fatal(err)
		}
		defer lease.release()
		defer store.silence(nil)
		defer others.Store(false)
		if _, err := second.acquire(ctx, runId); !errors.Is(err, ErrSessionClaimHeld) {
			t.Fatal("the session was taken at once", err)
		}
		begun := clock.Now()
		ends := begun.Add(settings.SessionClaimDuration)
		renewal := begun.Add(settings.SessionClaimRenewAfter)
		awaitSessionExpiryTimer(t, ctx, clock, renewal)
		for ; renewal.Add(settings.SessionClaimTimeout).Before(ends); renewal = renewal.Add(2 * settings.SessionClaimTimeout) {
			switch answered {
			case "the claim's read":
				store.silence(evsTestIsPush)
				clock.Advance(renewal.Sub(clock.Now()))
				store.awaitAsked(t, ctx)
			case "nothing after the claim's read":
				// the claim's own read is answered, and the write's first request is not
				store.silence(nil)
				if !lease.verify(ctx) {
					t.Fatal("the store did not answer for the claim")
				}
				var reads atomic.Int64
				store.silence(func(*http.Request) bool {
					reads.Add(1)
					return false
				})
				if !lease.verify(ctx) || reads.Load() == 0 {
					t.Fatal("the claim was not read at the store")
				}
				store.silence(func(*http.Request) bool { return reads.Add(-1) < 0 })
				clock.Advance(renewal.Sub(clock.Now()))
				store.awaitAsked(t, ctx)
			case "a plan that others overtook":
				others.Store(true)
				clock.Advance(renewal.Sub(clock.Now()))
				select {
				case <-planned:
				case <-ctx.Done():
					t.Fatal("the claim was not planned again")
				}
			case "a read that others overtook":
				store.silence(nil)
				testSessionClaimOthersWrite(t, ctx, writer.evsTestWriter, second)
				read := hold.arm(evsTestIsRead, false)
				defer read.let()
				clock.Advance(renewal.Sub(clock.Now()))
				awaitSessionClaimHeld(t, ctx, read)
				testSessionClaimOvertakeRead(t, ctx, writer.evsTestWriter, second)
				store.silence(evsTestIsRead)
				read.let()
				store.awaitAsked(t, ctx)
			}
			clock.Advance(settings.SessionClaimTimeout)
			awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(settings.SessionClaimTimeout))
			if !lease.live() || lease.ctx.Err() != nil {
				t.Fatalf("a renewal of which the store answered %s ended the lease within its term", answered)
			}
		}
		clock.Advance(ends.Sub(clock.Now()))
		second.clock.(*harnessTestClock).Advance(second.settings.SessionClaimDuration)
		successor, err := second.acquire(ctx, runId)
		if err != nil {
			t.Fatal("the session's next device was refused after the term", err)
		}
		defer successor.release()
		if lease.live() {
			t.Fatalf("two devices hold one session where the store answers %s of each renewal", answered)
		}
		select {
		case <-lease.done:
		case <-ctx.Done():
			t.Fatal("a lease whose term is over still renews")
		}
	}
}

// QD-2094. A holder that answers no part of a renewal in its time counts as away, though its link never said so, and the
// run goes on past its claim's term.
func TestSessionClaimHolderThatAnswersNothingIsAway(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	store := &sessionSlowTestStore{handler: writer.server, asked: make(chan struct{})}
	writer.holder.next = &evsTestTransport{handler: store}
	runId := NewId()
	claims, _ := testSessionClaimPairOn(t, writer.evsTestWriter, runId)
	clock, settings := claims.clock.(*harnessTestClock), claims.settings
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	lease, err := claims.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.release()
	version, begun := lease.version, clock.Now()
	awaitSessionExpiryTimer(t, ctx, clock, begun.Add(settings.SessionClaimRenewAfter))
	store.silence(func(*http.Request) bool { return true })
	defer store.silence(nil)
	for clock.Now().Before(begun.Add(settings.SessionClaimDuration)) {
		clock.Advance(settings.SessionClaimRenewAfter)
		store.awaitAsked(t, ctx)
		clock.Advance(settings.SessionClaimTimeout)
		awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(settings.SessionClaimRenewAfter))
		if !lease.live() || lease.ctx.Err() != nil {
			t.Fatal("a holder that gave no answer ended the lease")
		}
	}
	store.silence(nil)
	clock.Advance(settings.SessionClaimRenewAfter)
	awaitSessionClaimRenewal(t, ctx, lease, version)
}

// QD-2094, §17.8. A device that sleeps past its claim's term wakes with the lease's timers as they stood, and another one
// may hold the session by then. The clock check at its wake ends the run and what it has under way at once. They went on
// until the timers had run out the time slept.
func TestSessionClaimEndsAtTheClockCheckAfterASleep(t *testing.T) {
	owner, agent, peer := testSessionClaimSidecar(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	lease, runId := agent.lease, agent.Run().Id()
	clock, settings := lease.claims.clock.(*harnessTestClock), lease.claims.settings
	awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(settings.SessionClaimRenewAfter))
	if _, err := peer.acquire(ctx, runId); !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatal("the session was taken at once", err)
	}
	clock.Sleep(settings.SessionClaimRenewAfter)
	owner.CheckClock()
	if lease.ctx.Err() != nil {
		t.Fatal("a clock check ended a run within its claim's term")
	}
	clock.Sleep(settings.SessionClaimDuration)
	peer.clock.(*harnessTestClock).Advance(peer.settings.SessionClaimDuration)
	successor, err := peer.acquire(ctx, runId)
	if err != nil {
		t.Fatal("the session's next device was refused after the term", err)
	}
	defer successor.release()
	if lease.ctx.Err() != nil {
		t.Fatal("the lease's timers ran while the device slept")
	}
	owner.CheckClock()
	if lease.ctx.Err() == nil {
		t.Fatal("a run went on as its device woke, beside the one of the device that took the session")
	}
	agent.waitWorkClosed()
	if !successor.verify(ctx) {
		t.Fatal("the run that ended displaced its successor")
	}
}

// PROG-3, QD-2094. A store with too many requests at once, as while a batch of agents claims its sessions, answers 429,
// which refuses nothing. It proves no claim, but it ends none either: the renewal is asked again within the term. It was
// taken for the store's refusal and ended the run.
func TestSessionClaimOutlivesABusyStore(t *testing.T) {
	for _, held := range []bool{false, true} {
		var busy atomic.Bool
		var asked atomic.Int64
		handler := func(writer *evsTestWriter) http.Handler {
			return http.HandlerFunc(func(answer http.ResponseWriter, request *http.Request) {
				if busy.Load() && (evsTestIsRead(request) || evsTestIsPush(request)) {
					asked.Add(1)
					answer.WriteHeader(http.StatusTooManyRequests)
					return
				}
				writer.server.ServeHTTP(answer, request)
			})
		}
		var writer *evsTestWriter
		if held {
			// another device's store
			queued := newEvsQueueTestWriter(t)
			writer = queued.evsTestWriter
			queued.holder.next = &evsTestTransport{handler: handler(writer)}
		} else {
			writer = newEvsTestWriter(t)
			writer.test.client.http.transport = wrapSidecarApiTransport(&evsTestTransport{handler: handler(writer)})
		}
		runId := NewId()
		claims, _ := testSessionClaimPairOn(t, writer, runId)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		lease, err := claims.acquire(ctx, runId)
		if err != nil {
			t.Fatal(err)
		}
		defer lease.release()
		busy.Store(true)
		defer busy.Store(false)
		if lease.verify(ctx) || asked.Load() == 0 {
			t.Fatal("a store that took no request proved the claim")
		}
		if err := lease.renew(); !errors.Is(err, errSessionClaimUnanswered) {
			t.Fatalf("a renewal at a busy store: %v", err)
		}
		if lease.ctx.Err() != nil || !lease.live() {
			t.Fatal("a busy store ended a run whose claim still stands")
		}
		if _, err := claims.acquire(ctx, NewId()); !errors.Is(err, ErrSessionClaimUnavailable) || errors.Is(err, errSessionClaimStoreAway) {
			t.Fatalf("a session was started at a busy store: %v", err)
		}
		busy.Store(false)
		if err := lease.renew(); err != nil || !lease.verify(ctx) {
			t.Fatal("the claim was not renewed once the store took requests again", err)
		}
	}
}
