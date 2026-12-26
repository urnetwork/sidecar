//go:build !ios_extension && !sidecar_http && !js && !sidecar_page

package sidecar

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Has the store say for how long it has taken writes, by the waiting device's clock: since it began, an hour before, or
// since its last read-only period ended. pause begins a period, and the func it answers ends it.
func testSessionClaimStoreSays(writer *evsTestWriter, clock *harnessTestClock) (pause func() (pay func())) {
	since, paused := clock.Now().Add(-time.Hour), false
	set := func(isPaused bool) {
		writer.world.stateLock.Lock()
		defer writer.world.stateLock.Unlock()
		since, paused = clock.Now(), isPaused
	}
	func() {
		writer.world.stateLock.Lock()
		defer writer.world.stateLock.Unlock()
		writer.world.takesWrites = func() time.Duration {
			if paused {
				return 0
			}
			return clock.Now().Sub(since)
		}
	}()
	return func() func() {
		lift := testSessionClaimReadOnly(writer)
		set(true)
		return func() {
			lift()
			set(false)
		}
	}
}

// QD-2094. The store is read-only for a part of another device's wait: that device's write landed before it and its
// claim would after it, so it is refused nothing itself. The store refused the holder's renewals meanwhile, and its
// run goes on. The wait begins anew at the end of the period, which the store's answer tells. The other device took
// the session at once, and both held it until the holder's next renewal.
func TestSessionClaimReadOnlyWithinOneWait(t *testing.T) {
	for name := range testSessionClaimLooks(nil) {
		runId := NewId()
		writer, claims, second := testSessionClaimPair(t, runId)
		look := testSessionClaimLooks(writer)[name]
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		clock, other, settings := claims.clock.(*harnessTestClock), second.clock.(*harnessTestClock), claims.settings
		pause := testSessionClaimStoreSays(writer, other)
		lease, err := claims.acquire(ctx, runId)
		if err != nil {
			t.Fatal(err)
		}
		defer lease.release()
		version := lease.version
		if err := look(ctx, second, runId); !errors.Is(err, ErrSessionClaimHeld) {
			t.Fatalf("%s: the first look: %v", name, err)
		}
		before := settings.SessionClaimDuration - 2*settings.SessionClaimRenewAfter - time.Second
		other.Advance(before)
		pay := pause()
		testSessionClaimHolderAway(t, ctx, lease, 2)
		other.Advance(2 * settings.SessionClaimRenewAfter)
		pay()
		other.Advance(time.Second)
		// a term after the write that landed, of which the store took writes for all but the period
		if err := look(ctx, second, runId); !errors.Is(err, ErrSessionClaimHeld) || !lease.live() {
			t.Fatalf("%s: the session was not its holder's, whose run goes on (%t): %v", name, lease.live(), err)
		}
		clock.Advance(settings.SessionClaimRenewAfter)
		version = awaitSessionClaimRenewal(t, ctx, lease, version)
		other.Advance(settings.SessionClaimDuration)
		if err := look(ctx, second, runId); !errors.Is(err, ErrSessionClaimHeld) {
			t.Fatalf("%s: once its holder had renewed it: %v", name, err)
		}

		// a period in which the holder goes away for good moves the end of the wait to a term after itself, and no further
		pay = pause()
		lease.cancel()
		<-lease.done
		other.Advance(settings.SessionClaimRenewAfter)
		pay()
		other.Advance(settings.SessionClaimDuration - time.Millisecond)
		if err := look(ctx, second, runId); !errors.Is(err, ErrSessionClaimHeld) {
			t.Fatalf("%s: before the term was over: %v", name, err)
		}
		other.Advance(time.Millisecond)
		if err := look(ctx, second, runId); err != nil {
			t.Fatalf("%s: a claim that nobody renews still holds the session at version %d: %v", name, version, err)
		}
	}
}

// An ordinary takeover still takes one term, where the store says it has taken writes all along and where an older
// one says nothing.
func TestSessionClaimTakeoverStillTakesOneTerm(t *testing.T) {
	for _, says := range []bool{false, true} {
		runId := NewId()
		writer, claims, second := testSessionClaimPair(t, runId)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		other := second.clock.(*harnessTestClock)
		if says {
			testSessionClaimStoreSays(writer, other)
		}
		lease, err := claims.acquire(ctx, runId)
		if err != nil {
			t.Fatal(err)
		}
		lease.cancel()
		<-lease.done
		for _, wait := range []time.Duration{0, second.settings.SessionClaimDuration - time.Millisecond} {
			other.Advance(wait)
			if _, err := second.acquire(ctx, runId); !errors.Is(err, ErrSessionClaimHeld) {
				t.Fatalf("says %t: taken before one term: %v", says, err)
			}
		}
		other.Advance(time.Millisecond)
		successor, err := second.acquire(ctx, runId)
		if err != nil {
			t.Fatalf("says %t: not taken after one term: %v", says, err)
		}
		successor.release()
	}
}

// A store that refuses writes as the wait ends says so in its answer to the read, and the device hears that its
// storage is read-only, as before. Once the network has paid, it waits one term from then.
func TestSessionClaimReadOnlyAsTheWaitEnds(t *testing.T) {
	runId := NewId()
	writer, claims, second := testSessionClaimPair(t, runId)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	other, term := second.clock.(*harnessTestClock), second.settings.SessionClaimDuration
	pause := testSessionClaimStoreSays(writer, other)
	lease, err := claims.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.release()
	if _, err := second.acquire(ctx, runId); !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatal(err)
	}
	other.Advance(term)
	pay := pause()
	if _, err := second.acquire(ctx, runId); !errors.Is(err, errSessionClaimStoreReadOnly) {
		t.Fatalf("a claim in a read-only store: %v", err)
	}
	lease.cancel()
	<-lease.done
	pay()
	for range 2 {
		if _, err := second.acquire(ctx, runId); !errors.Is(err, ErrSessionClaimHeld) {
			t.Fatalf("a claim as the network paid: %v", err)
		}
		other.Advance(term / 2)
	}
	successor, err := second.acquire(ctx, runId)
	if err != nil {
		t.Fatalf("a claim one term after the network paid: %v", err)
	}
	successor.release()
}

// A device that waits for several claims of a lost machine waits on where the store was read-only meanwhile, for what
// is left of a term from then. It gave up after one wait, and nothing took the runs again. A claim that its holder
// renewed is waited for no more.
func TestSessionClaimAwaitsALapseOverAReadOnlyPeriod(t *testing.T) {
	runIds := []Id{NewId(), NewId()}
	writer, claims, second := testSessionClaimPair(t, runIds[0])
	writer.server.know(sessionClaimPath(runIds[1]))
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	other, term := second.clock.(*harnessTestClock), second.settings.SessionClaimDuration
	pause := testSessionClaimStoreSays(writer, other)
	vault, err := second.openCurrent()
	if err != nil {
		t.Fatal(err)
	}
	versions := map[Id]uint64{}
	leases := []*harnessSessionLease{}
	for _, runId := range runIds {
		lease, err := claims.acquire(ctx, runId)
		if err != nil {
			t.Fatal(err)
		}
		defer lease.release()
		leases = append(leases, lease)
		if _, versions[runId], err = second.observe(ctx, vault, runId); err != nil {
			t.Fatal(err)
		}
	}
	leases[0].cancel()
	<-leases[0].done
	lapsed := make(chan error, 1)
	begun := other.Now()
	go func() { lapsed <- second.awaitLapse(ctx, vault, versions) }()
	awaitSessionExpiryTimer(t, ctx, other, begun.Add(term))
	other.Advance(term / 3)
	pay := pause()
	other.Advance(term / 3)
	pay()
	paid := other.Now()
	claims.clock.(*harnessTestClock).Advance(claims.settings.SessionClaimRenewAfter)
	awaitSessionClaimRenewal(t, ctx, leases[1], versions[runIds[1]])
	other.Advance(begun.Add(term).Sub(paid))
	awaitSessionExpiryTimer(t, ctx, other, paid.Add(term))
	select {
	case err := <-lapsed:
		t.Fatalf("the wait ended with the store read-only during it: %v", err)
	default:
	}
	other.Advance(paid.Add(term).Sub(other.Now()))
	if err := <-lapsed; err != nil {
		t.Fatal(err)
	}
	successor, err := second.acquireVersion(ctx, runIds[0], vault, versions[runIds[0]])
	if err != nil {
		t.Fatalf("the lost machine's run was not taken: %v", err)
	}
	successor.release()
	if _, err := second.acquire(ctx, runIds[1]); !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatalf("a run whose holder renews it was taken: %v", err)
	}
}

// A daemon that crashed waits for its own claim to lapse, and where the store was read-only meanwhile, for what is
// left of a term from then, not for a whole one more.
func TestSessionClaimReopensOneTermAfterAReadOnlyPeriod(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	registry := newHarnessTestOpenRuns()
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{OpenRuns: registry})
	before := world.agent(t, &HarnessAgentSpec{Name: "interrupted"})
	runId := before.Run().Id()
	writer, own, _ := testSessionClaimPair(t, runId)
	clock, term := own.clock.(*harnessTestClock), own.settings.SessionClaimDuration
	pause := testSessionClaimStoreSays(writer, clock)
	restart, err := NewHarness(&HarnessArgs{
		Router: world.router, Journal: world.journal, Skill: world.skill, Runs: world.runs,
		Clock: clock, Tools: map[string]*HarnessToolSpec{}, TurnHooks: map[string]HarnessTurnHook{},
		WorkspaceParent: t.TempDir(), OpenRuns: registry, RunReader: &harnessTestRunReader{journal: world.journal},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restart.Close)
	restart.sessionClaims = own
	crashed := &harnessSessionClaims{open: own.open, clock: newHarnessTestClock(), settings: own.settings}
	lease, err := crashed.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	lease.cancel()
	<-lease.done

	done := make(chan error, 1)
	begun := clock.Now()
	go func() { done <- restart.reopenAsClaimsLapse(ctx) }()
	awaitSessionExpiryTimer(t, ctx, clock, begun.Add(term))
	clock.Advance(term / 3)
	pay := pause()
	clock.Advance(term / 3)
	pay()
	paid := clock.Now()
	clock.Advance(begun.Add(term).Sub(paid))
	awaitSessionExpiryTimer(t, ctx, clock, paid.Add(term))
	if _, open := restart.agentOf(before.Id()); open {
		t.Fatal("the run was taken up while its claim stood")
	}
	clock.Advance(paid.Add(term).Sub(clock.Now()))
	if err := <-done; err != nil {
		t.Fatalf("the run was not taken up once its claim lapsed: %v", err)
	}
	if agent, open := restart.agentOf(before.Id()); !open || agent.Run().Id() != runId {
		t.Fatal("the restart did not take up the crashed daemon's run")
	}
}

// The term has to have passed before the device asks. The store's answer says nothing of what it refuses from then
// on, so the time the answer takes counts for no part of the term.
func TestSessionClaimTermPassesBeforeTheRead(t *testing.T) {
	runId := NewId()
	writer, claims, second := testSessionClaimPair(t, runId)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	other, term := second.clock.(*harnessTestClock), second.settings.SessionClaimDuration
	lease, err := claims.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.release()
	if _, err := second.acquire(ctx, runId); !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatal(err)
	}
	other.Advance(term - time.Second)
	var once sync.Once
	func() {
		writer.world.stateLock.Lock()
		defer writer.world.stateLock.Unlock()
		writer.world.beforeRead = func(*protocol.EvsReadRequest) { once.Do(func() { other.Advance(time.Second) }) }
	}()
	if _, err := second.acquire(ctx, runId); !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatalf("a read begun within the term showed a lapse: %v", err)
	}
	successor, err := second.acquire(ctx, runId)
	if err != nil {
		t.Fatalf("a read begun after the term showed none: %v", err)
	}
	successor.release()
}
