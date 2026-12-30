//go:build !ios_extension && !sidecar_http && !js && !sidecar_page

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The ways a device looks at who holds a session: a start's or a Join's own, a continue's, and the session list's.
func testSessionClaimLooks(writer *evsTestWriter) map[string]func(ctx context.Context, claims *harnessSessionClaims, runId Id) error {
	return map[string]func(ctx context.Context, claims *harnessSessionClaims, runId Id) error{
		"start": func(ctx context.Context, claims *harnessSessionClaims, runId Id) error {
			lease, err := claims.acquire(ctx, runId)
			lease.release()
			return err
		},
		"continue": func(ctx context.Context, claims *harnessSessionClaims, runId Id) error {
			holder, err := claims.holder(ctx, runId)
			if err == nil && holder != (Id{}) {
				err = &SessionClaimHeldError{Holder: holder}
			}
			return err
		},
		"list": func(ctx context.Context, claims *harnessSessionClaims, runId Id) error {
			row := &SessionRunSize{RunId: runId}
			claims.project(ctx, &SessionSizes{LogId: writer.world.repoId, Runs: []*SessionRunSize{row}})
			if !row.ClaimKnown {
				return ErrSessionClaimUnavailable
			}
			if len(row.ClaimedBy) != 0 {
				return ErrSessionClaimHeld
			}
			return nil
		},
	}
}

// Has the store refuse every push as one that is read-only until the network pays, until the answered func lifts it.
func testSessionClaimReadOnly(writer *evsTestWriter) (lift func()) {
	return testSessionClaimRefusals(writer, http.StatusPaymentRequired, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT)
}

// QD-2094. A run goes on in a store that is read-only until the network pays, and its claim stays as it was. A device that
// only looked at the session there, however it looked, saw no lapse: once the network has paid it waits a full term, in
// which the run's next renewal lands. It took the session at once, beside the run that went on.
func TestSessionClaimSeenInAReadOnlyStoreShowsNoLapse(t *testing.T) {
	for name := range testSessionClaimLooks(nil) {
		runId := NewId()
		writer, claims, second := testSessionClaimPair(t, runId)
		look := testSessionClaimLooks(writer)[name]
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		clock, other, term := claims.clock.(*harnessTestClock), second.clock.(*harnessTestClock), second.settings.SessionClaimDuration
		lease, err := claims.acquire(ctx, runId)
		if err != nil {
			t.Fatal(err)
		}
		defer lease.release()
		version := lease.version
		held := func(when string) {
			t.Helper()
			var holder *SessionClaimHeldError
			if taken, err := second.acquire(ctx, runId); taken != nil || !errors.As(err, &holder) || holder.Holder != writer.world.signer.sidecarId {
				t.Fatalf("%s: %s the session was not its holder's: %v, %v", name, when, taken, err)
			}
		}

		lift := testSessionClaimReadOnly(writer)
		if err := look(ctx, second, runId); !errors.Is(err, ErrSessionClaimHeld) {
			t.Fatalf("%s: a look in the read-only store: %v", name, err)
		}
		testSessionClaimHolderAway(t, ctx, lease, 3)
		other.Advance(term)
		lift()
		held("as the network paid")
		if !lease.live() || !lease.verify(ctx) {
			t.Fatalf("%s: the run that went on lost its session", name)
		}
		clock.Advance(claims.settings.SessionClaimRenewAfter)
		awaitSessionClaimRenewal(t, ctx, lease, version)
		other.Advance(term)
		held("once its holder had renewed it")

		// the holder goes away, and one term later the session is free
		lease.cancel()
		<-lease.done
		other.Advance(term)
		successor, err := second.acquire(ctx, runId)
		if err != nil {
			t.Fatalf("%s: a claim that nobody renews still holds the session: %v", name, err)
		}
		successor.release()
	}
}

// QD-2094. Both devices are refused by a store that is read-only until the network pays, the one that waits first. It then
// pays, and the holder hears nothing more, so its run ends a term after its own last refusal. The other device's wait
// counts from a write that landed, which is later than any refusal. It counted from that device's refusal, and two devices
// held the session for as long as the holder's came after it.
func TestSessionClaimWaitOutlastsAHolderRefusedLater(t *testing.T) {
	runId := NewId()
	writer, claims, second := testSessionClaimPair(t, runId)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	clock, other, settings := claims.clock.(*harnessTestClock), second.clock.(*harnessTestClock), claims.settings
	silence, unanswered := testSessionClaimSilence(t, ctx, writer, claims)
	lease, err := claims.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.release()
	defer silence(nil)
	lift := testSessionClaimReadOnly(writer)
	if _, err := second.acquire(ctx, runId); !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatal(err)
	}
	testSessionClaimHolderAway(t, ctx, lease, 3)
	// each use there asked for a read of the claim beside the renewals, which must not be the one that meets the silence
	awaitTestState(t, "the lease took the last ask", func() bool { return len(lease.asked) == 0 })
	other.Advance(settings.SessionClaimDuration)
	if _, err := second.acquire(ctx, runId); !errors.Is(err, errSessionClaimStoreReadOnly) {
		t.Fatal(err)
	}
	if _, err := second.acquire(ctx, runId); !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatal(err)
	}
	// the holder is refused twice more, and never answered again
	for range 2 {
		awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(settings.SessionClaimRenewAfter))
		clock.Advance(settings.SessionClaimRenewAfter)
	}
	awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(settings.SessionClaimRenewAfter))
	other.Advance(2 * settings.SessionClaimRenewAfter)
	ends := clock.Now().Add(settings.SessionClaimDuration)
	lift()
	silence(func(*http.Request) bool { return true })
	clock.Advance(settings.SessionClaimRenewAfter)
	other.Advance(settings.SessionClaimRenewAfter)
	if taken, err := second.acquire(ctx, runId); taken != nil || !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatalf("the session was taken from a run that goes on, live %t: %v, %v", lease.live(), taken, err)
	}
	for clock.Now().Before(ends) {
		if !lease.live() {
			t.Fatal("silence ended the lease within its term")
		}
		unanswered()
		if clock.Now().Before(ends) {
			awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(settings.SessionClaimTimeout))
			clock.Advance(settings.SessionClaimTimeout)
		}
	}
	silence(nil)
	select {
	case <-lease.done:
	case <-ctx.Done():
		t.Fatal("a lease outlived its term in a store that gave no answer")
	}
	other.Advance(settings.SessionClaimDuration)
	successor, err := second.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	successor.release()
}

// QD-2094. A device's own renewal of another session tells it that the store was read-only for a while, though the store
// takes writes both as the device begins to wait and as the wait ends: a run whose renewals were refused in between goes
// on, so the wait begins anew.
func TestSessionClaimWaitBeginsAnewAtARefusedRenewal(t *testing.T) {
	runId, ownRunId := NewId(), NewId()
	writer, claims, second := testSessionClaimPair(t, runId)
	writer.server.know(sessionClaimPath(ownRunId))
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	other, settings := second.clock.(*harnessTestClock), second.settings
	lease, err := claims.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.release()
	own, err := second.acquire(ctx, ownRunId)
	if err != nil {
		t.Fatal(err)
	}
	defer own.release()
	if _, err := second.acquire(ctx, runId); !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatal(err)
	}
	lift := testSessionClaimReadOnly(writer)
	testSessionClaimHolderAway(t, ctx, lease, 2)
	testSessionClaimHolderAway(t, ctx, own, 1)
	lift()
	other.Advance(settings.SessionClaimRenewAfter)
	awaitSessionClaimRenewal(t, ctx, own, own.version)
	other.Advance(settings.SessionClaimRenewAfter)
	if taken, err := second.acquire(ctx, runId); taken != nil || !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatalf("the session was taken from a run that goes on, live %t: %v, %v", lease.live(), taken, err)
	}
}

// On a store that takes writes a session whose device went away is free one term after the first look at it, whichever
// look that was, and no sooner. The looks between write nothing, and one write serves every session a list shows.
func TestSessionClaimTakeoverTakesOneTerm(t *testing.T) {
	for name := range testSessionClaimLooks(nil) {
		runId, secondRunId := NewId(), NewId()
		writer, claims, second := testSessionClaimPair(t, runId)
		writer.server.know(sessionClaimPath(secondRunId))
		look := testSessionClaimLooks(writer)[name]
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		for _, runId := range []Id{runId, secondRunId} {
			lease, err := claims.acquire(ctx, runId)
			if err != nil {
				t.Fatal(err)
			}
			defer lease.release()
			lease.cancel()
			<-lease.done
		}
		var writes atomic.Int64
		func() {
			writer.server.stateLock.Lock()
			defer writer.server.stateLock.Unlock()
			writer.server.onPush = func(*EvsStatement) { writes.Add(1) }
		}()
		other, term := second.clock.(*harnessTestClock), second.settings.SessionClaimDuration
		const looks = 9
		for range looks {
			if err := look(ctx, second, runId); !errors.Is(err, ErrSessionClaimHeld) {
				t.Fatalf("%s: before its term the session was not held: %v", name, err)
			}
			other.Advance(term / looks)
		}
		if count := writes.Load(); count != 1 {
			t.Errorf("%s: %d looks at a claim that stands wrote %d times, not once", name, looks, count)
		}
		if holder, err := second.holder(ctx, runId); err != nil || holder != (Id{}) {
			t.Fatalf("%s: one term after the first look the session is held by %s: %v", name, holder, err)
		}
		successor, err := second.acquire(ctx, runId)
		if err != nil {
			t.Fatalf("%s: one term after the first look the session was not free: %v", name, err)
		}
		successor.release()

		// a session that nobody holds starts at once, with its claim as the one write
		writes.Store(0)
		again, err := second.acquire(ctx, runId)
		if err != nil || writes.Load() != 1 {
			t.Fatalf("%s: a session nobody holds took %d writes to start: %v", name, writes.Load(), err)
		}
		again.release()

		rows := []*SessionRunSize{{RunId: runId}, {RunId: secondRunId}}
		successor, err = second.acquire(ctx, runId)
		if err != nil {
			t.Fatal(err)
		}
		writes.Store(0)
		claims.project(ctx, &SessionSizes{LogId: writer.world.repoId, Runs: rows})
		if len(rows[0].ClaimedBy) != 1 || len(rows[1].ClaimedBy) != 1 || writes.Load() != 1 {
			t.Errorf("%s: a list of two held sessions wrote %d times: %v, %v", name, writes.Load(), rows[0].ClaimedBy, rows[1].ClaimedBy)
		}
		successor.release()
	}
}

// QD-2094, choice 163. On Community both devices lost the store's holder, and the one that waits for the session reaches it
// first. The run goes on without a term while its own device can't reach the holder, so the other takes the session as
// the owner decided. A run whose device returns within that wait, but whose renewals others overtake, has a term from its
// own return, which can end after the other's wait. It does not run on for that term: its first renewal that reads the
// claim finds the session taken and ends it.
func TestSessionClaimTakenAsItsHolderReturnsLater(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	runId := NewId()
	claims, second := testSessionClaimPairOn(t, writer.evsTestWriter, runId)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	clock, other, settings := claims.clock.(*harnessTestClock), second.clock.(*harnessTestClock), claims.settings
	var overtakes atomic.Bool
	planned := make(chan struct{})
	writer.test.client.SetWritePlanHook(func(renewal context.Context, plan *EvsWritePlan) error {
		if !overtakes.Load() {
			return nil
		}
		select {
		case planned <- struct{}{}:
		case <-renewal.Done():
		}
		<-renewal.Done()
		return errEvsIndexMoved
	})
	defer writer.test.client.SetWritePlanHook(nil)
	lease, err := claims.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.release()
	writer.holder.goAway()
	testSessionClaimHolderAway(t, ctx, lease, 3)

	// the other device reaches the holder again, and its wait begins
	if _, err := second.acquire(ctx, runId); !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatal(err)
	}
	testSessionClaimHolderAway(t, ctx, lease, 1)
	overtakes.Store(true)
	defer overtakes.Store(false)
	writer.holder.comeBack()
	clock.Advance(settings.SessionClaimRenewAfter)
	returned := clock.Now()
	select {
	case <-planned:
	case <-ctx.Done():
		t.Fatal("the claim was not written again")
	}
	clock.Advance(settings.SessionClaimTimeout)
	awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(settings.SessionClaimTimeout))
	if !lease.live() {
		t.Fatal("a renewal that came to no write ended the lease within its term")
	}

	other.Advance(settings.SessionClaimDuration)
	successor, err := second.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	defer successor.release()
	clock.Advance(settings.SessionClaimTimeout)
	select {
	case <-lease.done:
	case <-ctx.Done():
		t.Fatal("a run another device took went on")
	}
	if ran := clock.Now().Sub(returned); ran >= settings.SessionClaimDuration {
		t.Fatalf("the run went on for %s after its device returned", ran)
	}
	if lease.live() || !successor.verify(ctx) {
		t.Fatal("the lost lease still speaks for the session, or displaced its successor")
	}
}

// PAY-3, QD-2094. A store that is read-only until the network pays keeps each push that it refused for that, and has every
// further push of the vault wait once it keeps as many as it may. It still says with a read that it takes no writes, so a
// run goes on there as where its own claim was refused for the payment: one that has the session, one whose session begins
// there, and an agent's, whose claim is renewed beside it. A turn ended with "session claim unavailable: your vault didn't
// confirm that this device has the session". The same wait in a store that takes writes confirms nothing.
func TestSessionClaimStandsWhileAnUnpaidStoreHasPushesWait(t *testing.T) {
	refuse := func(writer *evsTestWriter, takesWrites time.Duration) {
		writer.world.stateLock.Lock()
		writer.world.takesWrites = func() time.Duration { return takesWrites }
		writer.world.stateLock.Unlock()
		// the rest of the test's time, so the client asks no more
		refusals := testSessionClaimRefusals(writer, http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_WAIT)
		t.Cleanup(refusals)
		writer.server.stateLock.Lock()
		defer writer.server.stateLock.Unlock()
		for _, refusal := range writer.server.pushRefusals {
			refusal.reply.RetryAfterMs = uint32(time.Hour.Milliseconds())
		}
	}
	for _, row := range []struct {
		name        string
		takesWrites time.Duration
		begun       bool
		want        sessionStanding
	}{
		{name: "a session held in an unpaid store", begun: true, want: sessionHeld},
		{name: "a session begun in an unpaid store", want: sessionHeld},
		{name: "a session held in a store that takes writes", takesWrites: time.Hour, begun: true, want: sessionUnproved},
	} {
		session := newTestOfflineSession(t, NewId())
		if !row.begun {
			refuse(session.writer, row.takesWrites)
		}
		lease := session.own(t)
		if row.begun {
			refuse(session.writer, row.takesWrites)
		}
		if standing, err := lease.take(t.Context(), time.Second, true); standing != row.want || (err == nil) != (row.want == sessionHeld) {
			t.Fatalf("%s: standing %v: %v, want %v", row.name, standing, err, row.want)
		}
		if row.want == sessionHeld && !lease.live() {
			t.Fatalf("%s: the run's session is over", row.name)
		}
	}

	runId := NewId()
	writer, claims, second := testSessionClaimPair(t, runId)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	lease, err := claims.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.release()
	refuse(writer, 0)
	testSessionClaimHolderAway(t, ctx, lease, 6)
	if _, err := second.acquire(ctx, runId); !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatalf("the agent's session was taken: %v", err)
	}
}
