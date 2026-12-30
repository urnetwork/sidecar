//go:build !ios_extension && !sidecar_http && !js && !sidecar_page

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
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
// may hold the session by then. The clock check at its wake ends the claim's proof at once, and has the person's own session
// ask for its claim at once: the answer that another device has it ends the run and what it has under way. They went on
// until the timers had run out the time slept. A scheduled run's session ends with the proof.
func TestSessionClaimEndsAtTheClockCheckAfterASleep(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	for _, start := range []func(t *testing.T) (*Sidecar, *harnessAgent, *harnessSessionClaims){testSessionClaimSidecar, testSessionClaimScheduledSidecar} {
		owner, agent, peer := start(t)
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
		if lease.proved().Err() == nil {
			t.Fatal("a claim whose term passed while its device slept is still proved")
		}
		// the clock stands from here on, so no timer of the lease's ends the run
		select {
		case <-lease.ctx.Done():
		case <-ctx.Done():
			t.Fatal("a run went on as its device woke, beside the one of the device that took the session")
		}
		agent.waitWorkClosed()
		if !successor.verify(ctx) {
			t.Fatal("the run that ended displaced its successor")
		}
	}
}

// Owner decision 1142, DESIGN-COMPUTE 7.10. The person's own session has no proof of its claim any more as its device wakes past
// the term, and its next step asks for the claim first: with another device in the session by then, nothing more runs here.
func TestSessionAsksForItsClaimAfterASleep(t *testing.T) {
	owner, agent, peer := testSessionClaimSidecar(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	lease, runId := agent.lease, agent.Run().Id()
	if _, err := peer.acquire(ctx, runId); !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatal("the session was taken at once", err)
	}
	lease.claims.clock.(*harnessTestClock).Sleep(lease.claims.settings.SessionClaimDuration)
	peer.clock.(*harnessTestClock).Advance(peer.settings.SessionClaimDuration)
	successor, err := peer.acquire(ctx, runId)
	if err != nil {
		t.Fatal("the session's next device was refused after the term", err)
	}
	defer successor.release()
	owner.CheckClock()
	if lease.proved().Err() == nil {
		t.Fatal("the claim counts as proved as its device wakes past the term")
	}
	if err := lease.work(ctx); !errors.Is(err, ErrSessionClaimHeld) || lease.open() {
		t.Fatal("a step ran beside the device that took the session", err)
	}
	if !successor.verify(ctx) {
		t.Fatal("the session that was lost displaced its successor")
	}
}

// Owner decision 1142. Where nobody took the session while the device slept, its claim is proved again at the wake, with no timer of the
// lease's, and the run goes on. A scheduled run's session ends with its claim's proof, whoever has it.
func TestSessionClaimIsAskedForAtOnceAfterASleep(t *testing.T) {
	owner, agent, _ := testSessionClaimSidecar(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	lease := agent.lease
	// as a session at work: one that was idle this long gives its claim up as soon as it is proved again
	defer lease.hold()()
	clock, settings := lease.claims.clock.(*harnessTestClock), lease.claims.settings
	awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(settings.SessionClaimRenewAfter))
	lease.stateLock.Lock()
	version := lease.version
	lease.stateLock.Unlock()
	clock.Sleep(settings.SessionClaimDuration)
	owner.CheckClock()
	awaitSessionClaimRenewal(t, ctx, lease, version)
	if lease.ctx.Err() != nil || !lease.verify(ctx) {
		t.Fatal("a session that nobody took ended as its device woke")
	}

	owner, agent, _ = testSessionClaimScheduledSidecar(t)
	lease = agent.lease
	lease.claims.clock.(*harnessTestClock).Sleep(settings.SessionClaimDuration)
	owner.CheckClock()
	if lease.ctx.Err() == nil {
		t.Fatal("a scheduled run went on past its claim's term")
	}
	agent.waitWorkClosed()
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

// A store that finishes a push whose sender gave up on it, as evs does (evsservice's newAttemptContext), when the test
// says so.
type sessionLateTestStore struct {
	handler http.Handler
	// the pushes it has and did not answer, each landed by calling it
	late chan func()

	stateLock sync.Mutex
	// leaves the next push unanswered
	holds bool
	// called with each request before it is served, nil for none
	before func(*http.Request)
}

func (self *sessionLateTestStore) ServeHTTP(answer http.ResponseWriter, request *http.Request) {
	self.stateLock.Lock()
	holds, before := self.holds && evsTestIsPush(request), self.before
	if holds {
		self.holds = false
	}
	self.stateLock.Unlock()
	if !holds {
		if before != nil {
			before(request)
		}
		self.handler.ServeHTTP(answer, request)
		return
	}
	body, _ := io.ReadAll(request.Body)
	push := request.Clone(context.WithoutCancel(request.Context()))
	push.Body = io.NopCloser(bytes.NewReader(body))
	self.late <- func() { self.handler.ServeHTTP(httptest.NewRecorder(), push) }
	<-request.Context().Done()
}

// Leaves the next push unanswered, and has before called with each request that is served from here on.
func (self *sessionLateTestStore) next(holds bool, before func(*http.Request)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.holds, self.before = holds, before
}

// TMPL-15, QD-2094. A busy store finishes a renewal that its lease gave up on while the next one is under way, before that
// one is planned or before its push. The claim that it finds is its own, so the next renewal goes over it and the run goes
// on. It was taken for the store's refusal and ended the run. Another device's claim in that place still ends it.
func TestSessionClaimOutlivesItsOwnLateRenewal(t *testing.T) {
	for _, landing := range []string{"before the plan", "before the push", "another device's", "first claim", "first claim, another device's"} {
		landing, first := strings.CutPrefix(landing, "first claim")
		landing = strings.TrimPrefix(landing, ", ")
		runId := NewId()
		writer, claims, second := testSessionClaimPair(t, runId)
		store := &sessionLateTestStore{handler: writer.server, late: make(chan func(), 1)}
		writer.test.client.http.transport = wrapSidecarApiTransport(&evsTestTransport{handler: store})
		clock, settings := claims.clock.(*harnessTestClock), claims.settings
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		lift := func() {}
		if first {
			// a run that started without a claim, whose first renewal writes it
			lift = testSessionClaimRefusals(writer, http.StatusPaymentRequired, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT)
		}
		lease, err := claims.acquire(ctx, runId)
		if err != nil {
			t.Fatal(err)
		}
		lift()
		defer lease.release()
		defer store.next(false, nil)
		awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(settings.SessionClaimRenewAfter))
		version := lease.version

		// how many reads a renewal makes of the claim before it plans its write
		var reads atomic.Int64
		store.next(false, func(request *http.Request) {
			if evsTestIsRead(request) {
				reads.Add(1)
			}
		})
		if !lease.verify(ctx) || reads.Load() == 0 {
			t.Fatal("the claim was not read at the store")
		}

		store.next(true, nil)
		clock.Advance(settings.SessionClaimRenewAfter)
		var land func()
		select {
		case land = <-store.late:
		case <-ctx.Done():
			t.Fatal("the claim was not renewed")
		}
		if landing == "another device's" {
			land = func() {
				vault, err := second.open()
				if err != nil {
					t.Error(err)
					return
				}
				claim := lease.claim
				claim.Holder, claim.LeaseId = vault.device, NewId()
				if _, err := vault.write(ctx, claim, version, second.settings); err != nil {
					t.Errorf("another device's claim: %v", err)
				}
			}
		}
		clock.Advance(settings.SessionClaimTimeout)
		awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(settings.SessionClaimTimeout))
		if lease.ctx.Err() != nil {
			t.Fatal("a renewal without an answer ended the lease")
		}

		var landed sync.Once
		store.next(false, func(request *http.Request) {
			due := evsTestIsPush(request)
			if landing != "before the push" {
				due = evsTestIsRead(request) && reads.Add(-1) < 0
			}
			if due {
				landed.Do(land)
			}
		})
		clock.Advance(settings.SessionClaimTimeout)
		renewed := func() bool {
			lease.stateLock.Lock()
			defer lease.stateLock.Unlock()
			return version < lease.version
		}
		awaitTestState(t, "the renewal ends", func() bool { return renewed() || lease.ctx.Err() != nil })
		if landing == "another device's" {
			if renewed() || lease.live() {
				t.Fatal("a session that another device took meanwhile was renewed")
			}
			continue
		}
		if lease.ctx.Err() != nil || !lease.live() {
			t.Fatalf("the session's own late renewal, which landed %q while the next one was made, ended the run", landing)
		}
		// the late one and the one that went over it
		if !lease.verify(ctx) || lease.version != version+2 {
			t.Fatalf("the claim is at version %d after %d", lease.version, version)
		}
	}
}

// TMPL-15, DESIGN-COMPUTE 41.9. A run that ends with its claim on its session stops at nobody's word, so it says why: to
// who watches it, and in the words for a scheduled run's person. It ended "aborted" with no reason. One that was told to
// stop shows no error, and its device's log still says what stopped it.
func TestSessionClaimThatEndsSaysWhyItsRunStopped(t *testing.T) {
	owner, agent, _ := testSessionClaimScheduledSidecar(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	router := agent.harness.router.(*harnessScriptedRouter)
	log := &harnessEventLog{events: make(chan *HarnessEvent, 4096)}
	// the harness's view: the agent's own ends with its close, whatever it had yet to deliver
	defer agent.harness.Subscribe(func(event *HarnessEvent) { log.events <- event })()
	clock, settings := agent.lease.claims.clock.(*harnessTestClock), agent.lease.claims.settings
	for _, stop := range []struct {
		end    func()
		shown  string
		text   string
		logged string
	}{
		{end: agent.Abort, text: "its agent was stopped before it finished; nothing was pushed", logged: "aborted, it was told to stop"},
		{end: func() {
			clock.Sleep(settings.SessionClaimDuration)
			owner.CheckClock()
		}, shown: harnessStopUnclaimed, text: "its agent stopped before it finished, because " + harnessStopUnclaimed + "; nothing was pushed", logged: "aborted, " + harnessStopUnclaimed},
	} {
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
		stop.end()
		events := log.until(t, HarnessEventAgentSettled)
		if err := agent.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		var shown string
		events[len(events)-1].Decode("errorMessage", &shown)
		if reason := harnessStopReason(events[len(events)-1]); reason != HarnessStopAborted || shown != stop.shown {
			t.Fatalf("the run ended %q and says %q, not %q", reason, shown, stop.shown)
		}
		err := templateAgentStop(agent, HarnessStopAborted)
		if words := templateStopWords(err); words != stop.text {
			t.Fatalf("the person reads %q, not %q", words, stop.text)
		}
		if cause := templateStopCause(err); !errors.Is(err, ErrProgramScheduledStopped) || !strings.HasSuffix(cause.Error(), stop.logged) {
			t.Fatalf("the device's log says %v, not %q", cause, stop.logged)
		}
	}
	agent.waitWorkClosed()
}
