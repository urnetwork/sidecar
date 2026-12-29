//go:build !sidecar_http && !js

// A pair whose contract the platform forgot (rpc_contract_ack.go), on a fake clock: whatever this side sends the peer
// is dropped until a new contract is asked for, and then goes again, as connect resends it. Each step moves the clock
// to a wait that is set, so nothing rests on a sleep.

package sidecar

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
)

// Drops all that the pair sends from here on, until from asks for a new contract with to; then what was dropped goes
// again, in its order, and nothing more is dropped. A message of several frames may still be on its way out when the
// contract comes: a frame dropped meanwhile goes again too, as connect sends each frame again until it is acknowledged.
// Answers the asks.
func testForgetContract(pair *testRpcPair, from *testRpcSide, to *testRpcSide) chan connect.Id {
	type lostFrame struct {
		from     *testRpcSide
		to       *testRpcSide
		envelope *protocol.Envelope
	}
	var stateLock sync.Mutex
	lost := []lostFrame{}
	// all that was dropped went again
	passes := false
	pair.stateLock.Lock()
	defer pair.stateLock.Unlock()
	pair.deliver = func(sender *testRpcSide, receiver *testRpcSide, envelope *protocol.Envelope) *protocol.Envelope {
		stateLock.Lock()
		defer stateLock.Unlock()
		if passes {
			return envelope
		}
		lost = append(lost, lostFrame{from: sender, to: receiver, envelope: envelope})
		return nil
	}
	asks := make(chan connect.Id, 16)
	from.stateLock.Lock()
	defer from.stateLock.Unlock()
	from.onRenewContract = func(peerId connect.Id) {
		asks <- peerId
		if peerId != to.clientId {
			return
		}
		next := func() (lostFrame, bool) {
			stateLock.Lock()
			defer stateLock.Unlock()
			if len(lost) == 0 {
				passes = true
				return lostFrame{}, false
			}
			frame := lost[0]
			lost = lost[1:]
			return frame, true
		}
		for frame, dropped := next(); dropped; frame, dropped = next() {
			frame.to.subprotocol.receive(connect.SourceId(frame.from.clientId), frame.envelope, frame.from.peerTo(frame.to))
		}
	}
	return asks
}

// Waits until side's clock has a wait for exactly at, set after its first count, failing past 10 s of real time, scaled.
func testAwaitContractWait(t *testing.T, side *testRpcSide, count int, at time.Time) {
	t.Helper()
	guard := time.After(testScaled(10 * time.Second))
	for {
		set, changed := side.clock.waitAt(count, at)
		if set {
			return
		}
		select {
		case <-changed:
		case <-guard:
			t.Fatal("nothing waits for the peer's client to acknowledge what was sent")
		}
	}
}

// A call, a Hello and an open to a peer that is there, each sent once the platform forgot the pair's contract, with no
// stream open between the two: each asks for a new contract after ContractAckTimeout and is answered under it, long
// before its own deadline.
func TestAPairWhoseContractIsForgottenIsReachedAgain(t *testing.T) {
	for _, test := range []struct {
		name string
		// the two have said Hello before the loss
		verified bool
		reach    func(ctx context.Context, from *testRpcSide, to *testRpcSide) error
	}{
		{
			name:     "a call",
			verified: true,
			reach: func(ctx context.Context, from *testRpcSide, to *testRpcSide) error {
				_, err := from.subprotocol.Call(ctx, Id(to.clientId), testCallType, []byte("which"), nil)
				return err
			},
		},
		{
			name: "a Hello",
			reach: func(ctx context.Context, from *testRpcSide, to *testRpcSide) error {
				return from.subprotocol.EnsureHello(ctx, Id(to.clientId))
			},
		},
		{
			name:     "an open",
			verified: true,
			reach: func(ctx context.Context, from *testRpcSide, to *testRpcSide) error {
				stream, err := from.subprotocol.OpenStream(ctx, Id(to.clientId), &StreamOpenRequest{Target: testStreamTarget})
				if err != nil {
					return err
				}
				return stream.Close()
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			pair, a, b := newTestStreamSides(t, nil)
			testStreamAccepting(t, b, testStreamTarget)
			if _, err := b.subprotocol.Handle(testCallType, func(_ context.Context, _ *SubprotocolRequest) ([]byte, error) {
				return []byte("this one"), nil
			}, nil); err != nil {
				t.Fatal(err)
			}
			if test.verified {
				if err := a.subprotocol.EnsureHello(t.Context(), Id(b.clientId)); err != nil {
					t.Fatal(err)
				}
			}
			asks := testForgetContract(pair, a, b)
			waits, _ := a.clock.waitCount.Get()
			start := a.clock.Now()
			reached := make(chan error, 1)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			go func() {
				reached <- test.reach(ctx, a, b)
			}()
			testAwaitContractWait(t, a, waits, start.Add(a.settings.ContractAckTimeout))
			if count := len(asks); count != 0 {
				t.Fatal("a new contract was asked for before the peer had its time to acknowledge")
			}

			a.clock.Advance(a.settings.ContractAckTimeout)
			if peerId := testAwait(t, asks, "the ask for a new contract"); peerId != b.clientId {
				t.Fatalf("a contract with %s was asked for, want %s", peerId, b.clientId)
			}
			if err := testAwait(t, reached, "the peer's answer"); err != nil {
				t.Fatal(err)
			}
			if count := len(asks); count != 0 {
				t.Errorf("%d more contracts were asked for", count)
			}
		})
	}
}

// A call whose body takes two frames, sent once the platform forgot the pair's contract, where connect takes the second only
// when the pair's messages pass again, as it does with a full queue. The wait counts from the first frame that went, so the
// call asks for the contract while it still has the rest to send, and is answered.
func TestACallThatStillSendsAsksForAContract(t *testing.T) {
	pair, a, b := newTestStreamSides(t, nil)
	var full atomic.Bool
	var sentCount atomic.Int64
	passes := make(chan struct{})
	a.onSend = func(_ *protocol.Envelope, destinationId connect.Id) {
		if full.Load() && destinationId == b.clientId && sentCount.Add(1) == 2 {
			select {
			case <-passes:
			case <-t.Context().Done():
			}
		}
	}
	if _, err := b.subprotocol.Handle(testCallType, func(_ context.Context, _ *SubprotocolRequest) ([]byte, error) {
		return []byte("both"), nil
	}, nil); err != nil {
		t.Fatal(err)
	}
	if err := a.subprotocol.EnsureHello(t.Context(), Id(b.clientId)); err != nil {
		t.Fatal(err)
	}
	asks := testForgetContract(pair, a, b)
	full.Store(true)
	waits, _ := a.clock.waitCount.Get()
	start := a.clock.Now()
	answered := make(chan error, 1)
	go func() {
		_, err := a.subprotocol.Call(t.Context(), Id(b.clientId), testCallType, make([]byte, 2*MaxEnvelopeBodyByteCount), nil)
		answered <- err
	}()
	testAwaitContractWait(t, a, waits, start.Add(a.settings.ContractAckTimeout))

	a.clock.Advance(a.settings.ContractAckTimeout)
	if peerId := testAwait(t, asks, "the ask for a new contract"); peerId != b.clientId {
		t.Fatalf("a contract with %s was asked for, want %s", peerId, b.clientId)
	}
	close(passes)
	if err := testAwait(t, answered, "the peer's answer"); err != nil {
		t.Fatal(err)
	}
}

// The asks go by the peer: one each ContractAckTimeout however many calls wait for it, none for a call whose frame was
// acknowledged, or whose sequence connect gave up, and none past a call's end.
func TestContractAsksGoByThePeer(t *testing.T) {
	_, a, b := newTestStreamSides(t, nil)
	// more than are ever asked for here, so that a limit that fails says so and holds up nobody
	asks := make(chan connect.Id, 128)
	func() {
		a.stateLock.Lock()
		defer a.stateLock.Unlock()
		a.onRenewContract = func(peerId connect.Id) {
			asks <- peerId
		}
	}()
	asked := func(what string, want ...connect.Id) {
		t.Helper()
		if len(asks) != len(want) {
			t.Fatalf("%s: %d asks, want %d", what, len(asks), len(want))
		}
		for _, peerId := range want {
			if got := <-asks; got != peerId {
				t.Errorf("%s: a contract with %s, want %s", what, got, peerId)
			}
		}
	}
	otherId := connect.NewId()
	watched := func(peerId connect.Id, count int) []*contractWatch {
		watches := []*contractWatch{}
		for range count {
			watch := a.subprotocol.watchContract(peerId)
			t.Cleanup(watch.end)
			watches = append(watches, watch)
		}
		return watches
	}
	// what the timer calls, here without the clock, so that each ask is made by the time this answers
	renew := func(watches []*contractWatch) {
		for _, watch := range watches {
			watch.renew()
		}
	}
	renew(watched(b.clientId, 100))
	renew(watched(otherId, 1))
	asked("a hundred calls to one peer and one to another", b.clientId, otherId)

	a.clock.Advance(a.settings.ContractAckTimeout)
	over := watched(b.clientId, 3)
	over[0].ack(ignoreSubprotocolAck)(nil)
	over[1].ack(ignoreSubprotocolAck)(errors.New("synthetic ack timeout"))
	over[2].end()
	renew(over)
	asked("acknowledged, given up and over")

	renew(watched(b.clientId, 2))
	asked("two that still wait", b.clientId)
	if stats := a.subprotocol.StreamStats(); stats.ContractRenewCount != 3 {
		t.Errorf("counted %d asks, want 3", stats.ContractRenewCount)
	}
}

// ContractAckTimeout 0 asks for none.
func TestContractAckTimeoutZeroAsksForNone(t *testing.T) {
	_, a, b := newTestStreamSides(t, func(settings *SidecarProtocolSettings) {
		settings.ContractAckTimeout = 0
	})
	watch := a.subprotocol.watchContract(b.clientId)
	defer watch.end()
	watch.sent()
	if watch.stop != nil {
		t.Error("a timer runs")
	}
}
