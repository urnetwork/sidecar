//go:build !sidecar_http && !js

package sidecar

// §6.4's Bound from M8 (PROTO-M8-02): a scheduled HeadCheck that an own app host leaves unanswered past
// HeadCheckTimeout summons it where this device needs a witness, once a HeadCheckWakeInterval; a desktop, another
// member's device and a peer that answered with an error are not summoned; and a summoned host that answers counts as a
// witness (FS-85's and FS-100's wakes rest on this). On the rpc pair's fake clock, with the summons recorded where POST
// /sidecar/wake would go.

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Re-attaches side's HeadCheck with a summons that records each ask and an app host test, and the world's
// identities.
func testAttachHeadCheckWake(t *testing.T, world *testHeadCheckWorld, side *testHeadCheckSide, appHost func(sidecarId Id) bool) chan Id {
	t.Helper()
	return testAttachHeadCheckWakeAnswered(t, world, side, appHost, func() error { return nil })
}

// testAttachHeadCheckWake, each summons answered as answer says when it is asked.
func testAttachHeadCheckWakeAnswered(t *testing.T, world *testHeadCheckWorld, side *testHeadCheckSide, appHost func(sidecarId Id) bool, answer func() error) chan Id {
	t.Helper()
	side.detach()
	asks := make(chan Id, 16)
	detach, err := side.subprotocol.AttachHeadCheck(&HeadCheckEnv{
		Stop: side.stop,
		Candidates: func() []HeadCheckCandidate {
			side.stateLock.Lock()
			defer side.stateLock.Unlock()
			return slices.Clone(side.candidates)
		},
		Identity: func(ctx context.Context, sidecarId Id) (*SidecarIdentityRecord, error) {
			for _, other := range world.sides {
				if other.sidecarId == sidecarId {
					return &SidecarIdentityRecord{SidecarId: sidecarId, Binding: other.binding}, nil
				}
			}
			return nil, errors.New("no such sidecar")
		},
		Wake: func(ctx context.Context, sidecarId Id) error {
			asks <- sidecarId
			return answer()
		},
		AppHost: appHost,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(detach)
	side.detach = detach
	// the round at start, with no candidates yet
	side.awaitRounds(1)
	return asks
}

// Waits until the side's transport has finished count summonses, either way.
func testAwaitWakes(t *testing.T, side *testHeadCheckSide, count uint64) {
	t.Helper()
	transport := side.subprotocol.headCheck.Load()
	for {
		wakeCount, notify := transport.wakeCount.Get()
		if count <= wakeCount {
			return
		}
		select {
		case <-notify:
		case <-time.After(testSubprotocolAwaitTimeout):
			t.Fatalf("%d summonses of %d", wakeCount, count)
		}
	}
}

// The decision alone: a silent own app host is summoned once this device's last witness is HeadCheckWakeAge old, at most
// once a HeadCheckWakeInterval; a desktop, another member's device and a peer that answered with an error are not.
func TestHeadCheckWakeSummonsOnlyASilentOwnAppHost(t *testing.T) {
	world := newTestHeadCheckWorldOf(t, 10)
	a := world.add(testMainChain, 10, nil)
	phone := world.add(testMainChain, 10, nil)
	desktop := world.add(testMainChain, 10, nil)
	asks := testAttachHeadCheckWake(t, world, a, func(sidecarId Id) bool { return sidecarId == phone.sidecarId })
	transport := a.subprotocol.headCheck.Load()
	silent := &SubprotocolError{Code: protocol.ErrorCode_ERR_DEADLINE_EXCEEDED}

	// a phone that sleeps through half a day is left alone: its hourly wake is a notice's
	a.clock.Advance(a.settings.HeadCheckWakeAge - time.Second)
	transport.wakeIfSilent(phone.sidecarId, true, silent)
	if stats := transport.wakeStats(); stats != (HeadCheckWakeStats{WakeUnneededCount: 1}) {
		t.Fatalf("stats %+v before the witness is old", stats)
	}
	a.clock.Advance(time.Second)
	transport.wakeIfSilent(desktop.sidecarId, true, silent)
	transport.wakeIfSilent(phone.sidecarId, false, silent)
	transport.wakeIfSilent(phone.sidecarId, true, &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE})
	transport.wakeIfSilent(phone.sidecarId, true, errors.New("not a protocol error"))
	transport.wakeIfSilent(phone.sidecarId, true, silent)
	testAwaitWakes(t, a, 1)
	if asked := testAwait(t, asks, "a summons"); asked != phone.sidecarId {
		t.Fatalf("summoned %s", asked)
	}
	// within the interval: held
	a.clock.Advance(a.settings.HeadCheckWakeInterval - time.Second)
	transport.wakeIfSilent(phone.sidecarId, true, silent)
	if stats := transport.wakeStats(); stats.WakeCount != 1 || stats.WakeHeldCount != 1 {
		t.Fatalf("stats %+v", stats)
	}
	// past it: summoned again
	a.clock.Advance(time.Second)
	transport.wakeIfSilent(phone.sidecarId, true, silent)
	testAwaitWakes(t, a, 2)
	if asked := testAwait(t, asks, "the second summons"); asked != phone.sidecarId {
		t.Fatalf("summoned %s", asked)
	}
	select {
	case asked := <-asks:
		t.Fatalf("summoned %s too", asked)
	default:
	}
}

// A summons is for a witness this device needs: at once while no peer holds a revocation it signed, and never while its
// last witness is fresh. One api refused is asked for again a WakeInterval later, when the hour api keeps is up, one it
// took only a HeadCheckWakeInterval later, and a client generation that starts again keeps the wait.
func TestHeadCheckWakeIsForAWitnessThisDeviceNeeds(t *testing.T) {
	world := newTestHeadCheckWorldOf(t, 10)
	a := world.add(testMainChain, 10, nil)
	phone := world.add(testMainChain, 10, nil)
	advance := func(timeout time.Duration) {
		a.clock.Advance(timeout)
		phone.clock.Advance(timeout)
	}
	isPhone := func(sidecarId Id) bool { return sidecarId == phone.sidecarId }
	silent := &SubprotocolError{Code: protocol.ErrorCode_ERR_DEADLINE_EXCEEDED}
	answers := make(chan error, 2)
	answers <- &SidecarApiError{Route: sidecarWakeRoute, Status: 429}
	answers <- nil
	asks := testAttachHeadCheckWakeAnswered(t, world, a, isPhone, func() error { return <-answers })
	transport := a.subprotocol.headCheck.Load()

	a.stop.TrackRevocation(10)
	transport.wakeIfSilent(phone.sidecarId, true, silent)
	testAwaitWakes(t, a, 1)
	testAwait(t, asks, "the summons for the revocation's witness")
	advance(a.settings.WakeInterval - time.Second)
	transport.wakeIfSilent(phone.sidecarId, true, silent)
	if stats := transport.wakeStats(); stats != (HeadCheckWakeStats{WakeFailedCount: 1, WakeHeldCount: 1}) {
		t.Fatalf("stats %+v within the hour of a refusal", stats)
	}
	advance(time.Second)
	transport.wakeIfSilent(phone.sidecarId, true, silent)
	testAwaitWakes(t, a, 2)
	testAwait(t, asks, "the summons once the refusal's hour is up")

	// the client generation ends and another starts
	asks = testAttachHeadCheckWake(t, world, a, isPhone)
	transport = a.subprotocol.headCheck.Load()
	advance(a.settings.HeadCheckWakeInterval - time.Second)
	transport.wakeIfSilent(phone.sidecarId, true, silent)
	if stats := transport.wakeStats(); stats != (HeadCheckWakeStats{WakeHeldCount: 1}) {
		t.Fatalf("stats %+v in the generation after the summons", stats)
	}
	advance(time.Second)
	transport.wakeIfSilent(phone.sidecarId, true, silent)
	testAwaitWakes(t, a, 1)
	testAwait(t, asks, "the summons an interval after the last")

	// awake, the phone holds the revocation and witnesses, and is left alone from then on
	if witnessed, err := a.subprotocol.HeadCheckNow(t.Context(), Id(phone.clientId)); err != nil || !witnessed {
		t.Fatalf("the woken phone: witnessed %t, %v", witnessed, err)
	}
	if positions := a.stop.UnwitnessedRevocations(); len(positions) != 0 {
		t.Fatalf("the revocations at %v are still unwitnessed", positions)
	}
	advance(a.settings.HeadCheckWakeInterval)
	transport.wakeIfSilent(phone.sidecarId, true, silent)
	if stats := transport.wakeStats(); stats != (HeadCheckWakeStats{WakeCount: 1, WakeHeldCount: 1, WakeUnneededCount: 1}) {
		t.Fatalf("stats %+v with a fresh witness", stats)
	}
}

// Through a round: the own app host's HeadCheck is lost, the round's call waits out HeadCheckTimeout and the host is
// summoned; once it answers, its exchange is a witness.
func TestHeadCheckRoundSummonsASilentAppHostThatThenWitnesses(t *testing.T) {
	world := newTestHeadCheckWorldOf(t, 10)
	a := world.add(testMainChain, 10, nil)
	phone := world.add(testMainChain, 10, nil)
	asks := testAttachHeadCheckWake(t, world, a, func(sidecarId Id) bool { return sidecarId == phone.sidecarId })
	if _, err := a.subprotocol.HeadCheckNow(t.Context(), Id(phone.clientId)); err != nil {
		t.Fatal(err)
	}
	witnessedBefore := a.stop.WitnessedAt()
	// half a day on, this device needs a witness again; the hourly round due meanwhile finds no one to pick
	a.clock.Advance(a.settings.HeadCheckWakeAge)
	phone.clock.Advance(a.settings.HeadCheckWakeAge)
	a.awaitRounds(2)

	// HeadStopState's loop sets a wait on a's clock whenever a step wakes it, so the clock's next wait need not
	// be the one an Advance means to fire: each Advance waits for a wait set after a count and due by the time
	// it reaches. Ahead of each such wait the test sets a stray one of its own, due an interval out as the
	// loop's are, so every run meets that order.
	setStrayWait := func() {
		a.clock.After(a.settings.HeadCheckInterval)
	}

	// the phone's app is suspended: what reaches it is lost
	// each lost HeadCheck tells the test how many waits the clock had set as it was lost, sets a stray one and
	// holds the call at its send until the test lets it go, so the test looks for the call's own wait before
	// the call sets it
	dropped := make(chan int, 4)
	sendHold := make(chan struct{})
	releaseSend := sync.OnceFunc(func() {
		close(sendHold)
	})
	// before the transport's detach, which waits for the round
	t.Cleanup(releaseSend)
	a.setDeliver(func(from *testRpcSide, to *testRpcSide, envelope *protocol.Envelope) *protocol.Envelope {
		if from == a.testRpcSide && to == phone.testRpcSide && protocol.MessageType(envelope.Type) == protocol.MessageType_HEAD_CHECK {
			waitCount, _ := a.clock.waitCount.Get()
			setStrayWait()
			dropped <- waitCount
			<-sendHold
			return nil
		}
		return envelope
	})
	func() {
		a.stateLock.Lock()
		defer a.stateLock.Unlock()
		a.candidates = []HeadCheckCandidate{{SidecarId: phone.sidecarId, Own: true}}
	}()
	waitCount, _ := a.clock.waitCount.Get()
	setStrayWait()
	a.subprotocol.headCheck.Load().requestRound()
	// the request waits out HeadCheckTimeout from the last round, then the round's call waits it out again
	a.clock.awaitWaitDue(waitCount, a.clock.Now().Add(a.settings.HeadCheckTimeout))
	a.clock.Advance(a.settings.HeadCheckTimeout)
	droppedWaitCount := testAwait(t, dropped, "the lost HeadCheck")
	// the round, and so its call, started at the Advance above
	deadline := a.clock.Now().Add(a.settings.HeadCheckTimeout)
	// held at its send, the call has no wait yet while the stray one is past the count: an Advance on the next
	// wait would leave the call waiting for an instant already passed
	if due, _ := a.clock.waitDue(droppedWaitCount, deadline); due {
		t.Fatalf("a wait due by the call's deadline while the call is held at its send")
	}
	releaseSend()
	a.clock.awaitWaitDue(droppedWaitCount, deadline)
	a.clock.Advance(a.settings.HeadCheckTimeout)
	testAwaitWakes(t, a, 1)
	if asked := testAwait(t, asks, "the summons"); asked != phone.sidecarId {
		t.Fatalf("summoned %s", asked)
	}

	// woken, it answers, and the exchange counts as a witness
	a.setDeliver(nil)
	a.clock.Advance(time.Second)
	witnessed, err := a.subprotocol.HeadCheckNow(t.Context(), Id(phone.clientId))
	if err != nil || !witnessed {
		t.Fatalf("the woken host: witnessed %t, %v", witnessed, err)
	}
	if !witnessedBefore.Before(a.stop.WitnessedAt()) {
		t.Errorf("witnessed_at %s, before the summons %s", a.stop.WitnessedAt(), witnessedBefore)
	}
}
