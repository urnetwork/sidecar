//go:build !ios_extension && !sidecar_http && !js

// The rounds of a device that slept (§6.4, D-TRUST-10). The bound counts the time asleep and the rounds' timer does not, so
// the host's clock check and the first seal after a sleep ask for the round that finds a witness, and the first call to a
// peer starts an exchange.

package sidecar

import (
	"context"
	"testing"
	"time"
)

// A clock's time now with a process's own reading beside the wall's, as time.Now gives it, from which testClockSlept
// makes the time after a sleep.
func testClockAwake(clock *testEnvelopeClock) time.Time {
	at := time.Now()
	at = at.Add(clock.Now().Sub(at))
	testClockSet(clock, at)
	return at
}

// Puts the clock at now and fires no wait, as none ends while the device sleeps.
func testClockSet(clock *testEnvelopeClock, now time.Time) {
	clock.stateLock.Lock()
	defer clock.stateLock.Unlock()
	clock.now = now
}

// A seal asks for a round once the last one is an interval old by the wall clock, in a shared group and in an own one, and
// not again once a round began. One refused for want of a witness asks each time: the round before it found nobody.
func TestHeadStopSealAsksForTheRoundADeviceSleptPast(t *testing.T) {
	fixture := newTestHeadStop(t)
	interval := fixture.stop.env.Settings.HeadCheckInterval
	set := func(now time.Time) {
		fixture.quiesce()
		fixture.clock.stateLock.Lock()
		defer fixture.clock.stateLock.Unlock()
		fixture.clock.now = now
	}
	seal := func(what string, groupId Id, wantCause HeadStopCause, wantRound bool) {
		t.Helper()
		if cause := fixture.cause(groupId); cause != wantCause {
			t.Fatalf("%s: stopped for %q, want %q", what, cause, wantCause)
		}
		asked := 0
		for 0 < len(fixture.rounds) {
			<-fixture.rounds
			asked += 1
		}
		if (asked == 1) != wantRound || 1 < asked {
			t.Fatalf("%s: asked for %d rounds, want one: %t", what, asked, wantRound)
		}
	}
	awake := time.Now()
	set(awake)
	if fixture.exchange(testHeadPeer, fixture.device.message(testMainChain.pin(10))) == nil {
		t.Fatal("no witness")
	}
	seal("before the round a start runs itself", testHeadSharedGroup, "", false)
	fixture.stop.round()
	set(testClockSlept(t, awake, time.Minute, interval-2*time.Minute))
	seal("a minute before the next round", testHeadSharedGroup, "", false)
	set(testClockSlept(t, awake, time.Minute, interval-time.Minute))
	seal("an interval after the round, most of it slept", testHeadSharedGroup, "", true)
	seal("an own group's", testHeadOwnGroup, "", true)
	fixture.stop.round()
	seal("once the round began", testHeadSharedGroup, "", false)

	set(testClockSlept(t, awake, time.Hour, (WitnessBoundDefaultHours-1)*time.Hour))
	fixture.stop.round()
	seal("at the bound, a round just run", testHeadSharedGroup, HeadStopUnwitnessed, true)
	seal("at the bound again", testHeadSharedGroup, HeadStopUnwitnessed, true)
	seal("an own group's at the bound", testHeadOwnGroup, "", false)
	if fixture.exchange(testHeadPeer, fixture.device.message(testMainChain.pin(10))) == nil {
		t.Fatal("no witness")
	}
	seal("once witnessed", testHeadSharedGroup, "", false)
}

// A host's check of the clock after a sleep asks for the round the device slept past, once, before anything is sealed.
func TestSidecarCheckClockAsksForTheRoundADeviceSleptPast(t *testing.T) {
	fixture := newTestHeadStop(t)
	settings := DefaultSidecarSettings()
	settings.Log = NewNoopLogger()
	running := newSidecarBase(&testSidecarHost{}, settings)
	// no stop state is installed yet
	running.CheckClock()
	witness := newPageWitness(t.Context(), running, &pageWitnessSources{}, DefaultPageWitnessSettings())
	defer witness.close()
	witness.stop = fixture.stop
	remove := running.InstallHeadCheckStatus(witness)
	defer remove()
	interval := fixture.stop.env.Settings.HeadCheckInterval
	awake := time.Now()
	check := func(what string, now time.Time, wantCount int) {
		t.Helper()
		fixture.quiesce()
		func() {
			fixture.clock.stateLock.Lock()
			defer fixture.clock.stateLock.Unlock()
			fixture.clock.now = now
		}()
		running.CheckClock()
		if count := len(fixture.rounds); count != wantCount {
			t.Fatalf("%s: %d rounds asked for, want %d", what, count, wantCount)
		}
	}
	check("before the round a start runs itself", awake, 0)
	fixture.stop.round()
	check("a minute before the next round", testClockSlept(t, awake, time.Minute, interval-2*time.Minute), 0)
	slept := testClockSlept(t, awake, time.Minute, interval-time.Minute)
	check("an interval after the round, most of it slept", slept, 1)
	fixture.stop.round()
	check("once the round began", slept, 1)
}

// A laptop opened after three days asleep, its peer awake: the first seal is refused, and the next one passes, with the
// laptop awake for no longer than an exchange takes.
func TestHeadCheckSealsAgainSoonAfterDaysAsleep(t *testing.T) {
	world := newTestHeadCheckWorldOf(t, 10)
	phone := world.add(testMainChain, 10, nil)
	world.known = []HeadCheckCandidate{{SidecarId: phone.sidecarId, Own: true, SharesRepo: true}}
	laptop := world.add(testMainChain, 10, nil)
	laptop.awaitRounds(1)
	rounds := laptop.subprotocol.headCheck.Load().roundCount
	testClockAwake(laptop.clock)
	laptop.clock.Advance(laptop.settings.HeadCheckInterval)
	awaitTestPage(t, "the round of an hour awake", rounds, func(count uint64) bool { return 2 <= count })
	awake := laptop.clock.Now()
	if !laptop.stop.WitnessedAt().Equal(awake) {
		t.Fatalf("witnessed at %s, not %s", laptop.stop.WitnessedAt(), awake)
	}

	testClockSet(laptop.clock, testClockSlept(t, awake, laptop.settings.HeadCheckTimeout, WitnessBoundDefaultHours*time.Hour))
	groupId := NewId()
	if err := laptop.stop.SealAllowed(groupId); err == nil {
		t.Fatal("sealed past the bound with no witness")
	}
	awaitTestPage(t, "the round a refused seal asks for", rounds, func(count uint64) bool { return 3 <= count })
	if err := laptop.stop.SealAllowed(groupId); err != nil {
		t.Fatalf("still stopped once its peer answered: %v", err)
	}
}

// The first call to a peer after an hour asleep starts an exchange, as one after an hour awake does.
func TestHeadCheckFirstExchangeCountsTheTimeADeviceSlept(t *testing.T) {
	world := newTestHeadCheckWorldOf(t, 10)
	a := world.add(testMainChain, 10, nil)
	b := world.add(testMainChain, 10, nil)
	if _, err := b.subprotocol.Handle(testCallType, func(ctx context.Context, request *SubprotocolRequest) ([]byte, error) {
		return []byte("answered"), nil
	}, nil); err != nil {
		t.Fatal(err)
	}
	a.awaitRounds(1)
	exchanges := a.subprotocol.headCheck.Load().exchangeCount
	awake := testClockAwake(a.clock)
	call := func(what string, wantCount uint64) {
		t.Helper()
		if _, err := a.subprotocol.Call(t.Context(), Id(b.clientId), testCallType, []byte("ask"), nil); err != nil {
			t.Fatal(err)
		}
		awaitTestPage(t, what, exchanges, func(count uint64) bool { return wantCount <= count })
		if count := len(a.sentHeadChecks(t)); uint64(count) != wantCount {
			t.Fatalf("%s: %d HeadChecks, want %d", what, count, wantCount)
		}
	}
	call("the first call", 1)
	interval := a.settings.HeadCheckInterval
	testClockSet(a.clock, testClockSlept(t, awake, time.Minute, interval-2*time.Minute))
	call("a call within the interval", 1)
	testClockSet(a.clock, testClockSlept(t, awake, time.Minute, interval-time.Minute))
	call("a call an interval later, most of it slept", 2)
}
