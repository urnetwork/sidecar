// What the checks of parts share: memory goes to the waits in the order they came and never past its bound, a turn to
// each network in rotation and never more than its share, and a wait that ends takes nothing with it.

package smtpedgeservice

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A clock whose waits a test ends itself: every After fires when fire is called.
type testProofClock struct {
	sidecar.Clock
	fired chan time.Time
}

func (self *testProofClock) After(d time.Duration) <-chan time.Time {
	return self.fired
}

func (self *testProofClock) fire() {
	close(self.fired)
}

func newTestProofClock() *testProofClock {
	return &testProofClock{fired: make(chan time.Time)}
}

// The turn a wait got, or why it got none.
type testProofTurn struct {
	networkId sidecar.Id
	done      func()
	err       error
}

// Starts a wait and returns once it stands in the queue.
func testTakeTurn(t *testing.T, turns *smtpProofTurns, ctx context.Context, networkId sidecar.Id, taken chan *testProofTurn) {
	t.Helper()
	_, waitCount := turns.counts()
	go func() {
		done, err := turns.take(ctx, networkId)
		taken <- &testProofTurn{networkId: networkId, done: done, err: err}
	}()
	for {
		if _, count := turns.counts(); waitCount < count {
			return
		}
		time.Sleep(time.Millisecond)
	}
}

func TestProofTurnsRotateOverNetworks(t *testing.T) {
	settings := DefaultSmtpEdgeSettings()
	settings.ProofVerifyCount = 3
	settings.ProofVerifyNetworkCount = 2
	turns := newSmtpProofTurns(settings, newTestProofClock())
	ctx := context.Background()
	many, one, other := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	take := func(networkId sidecar.Id) func() {
		done, err := turns.take(ctx, networkId)
		if err != nil {
			t.Fatal(err)
		}
		return done
	}
	// two of the busy network's run, its share, and its third waits though a turn is free
	first, second := take(many), take(many)
	taken := make(chan *testProofTurn, 16)
	for range 5 {
		testTakeTurn(t, turns, ctx, many, taken)
	}
	if running, waiting := turns.counts(); running != 2 || waiting != 5 {
		t.Fatalf("%d run, %d wait", running, waiting)
	}
	// another network takes the free turn at once, past the five
	third := take(one)
	// with every turn taken, two more networks wait behind the five
	testTakeTurn(t, turns, ctx, one, taken)
	testTakeTurn(t, turns, ctx, other, taken)
	// each turn given back goes to the next network in rotation that is under its share
	order := []sidecar.Id{}
	next := func(done func()) func() {
		done()
		turn := <-taken
		if turn.err != nil {
			t.Fatal(turn.err)
		}
		order = append(order, turn.networkId)
		return turn.done
	}
	a := next(first)
	b := next(second)
	c := next(third)
	want := []sidecar.Id{many, one, other}
	for i, networkId := range want {
		if order[i] != networkId {
			t.Fatalf("turn %d went to the wrong network", i)
		}
	}
	// the last four are the busy network's, one after another
	for range 4 {
		a = next(a)
	}
	a()
	b()
	c()
	if running, waiting := turns.counts(); running != 0 || waiting != 0 || len(turns.networkIdTurns) != 0 || len(turns.rotation) != 0 {
		t.Fatalf("%d run, %d wait, %d networks and %d in rotation are left", running, waiting, len(turns.networkIdTurns), len(turns.rotation))
	}
	// a turn given back twice is given back once
	done := take(one)
	done()
	done()
	if running, _ := turns.counts(); running != 0 {
		t.Fatalf("%d run", running)
	}
}

func TestProofTurnsRefuseALongWaitAndAFullQueue(t *testing.T) {
	settings := DefaultSmtpEdgeSettings()
	settings.ProofVerifyCount = 1
	settings.ProofVerifyWaitMaxCount = 2
	clock := newTestProofClock()
	turns := newSmtpProofTurns(settings, clock)
	networkId := sidecar.NewId()
	done, err := turns.take(context.Background(), networkId)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	left, stayed := make(chan *testProofTurn, 1), make(chan *testProofTurn, 1)
	testTakeTurn(t, turns, ctx, networkId, left)
	testTakeTurn(t, turns, context.Background(), networkId, stayed)
	if _, err := turns.take(context.Background(), sidecar.NewId()); !errors.Is(err, errSmtpProofBusy) {
		t.Fatalf("a third wait: %v", err)
	}
	cancel()
	if turn := <-left; !errors.Is(turn.err, context.Canceled) {
		t.Fatalf("a wait whose sender left: %v", turn.err)
	}
	clock.fire()
	if turn := <-stayed; !errors.Is(turn.err, errSmtpProofBusy) {
		t.Fatalf("a wait past its limit: %v", turn.err)
	}
	done()
	if running, waiting := turns.counts(); running != 0 || waiting != 0 || len(turns.networkIdTurns) != 0 || len(turns.rotation) != 0 {
		t.Fatalf("%d run, %d wait after all ended", running, waiting)
	}
}

func TestProofMemoryIsServedInOrder(t *testing.T) {
	settings := DefaultSmtpEdgeSettings()
	settings.ProofMemoryMaxByteCount = 100
	settings.ProofVerifyWaitMaxCount = 2
	clock := newTestProofClock()
	memory := newSmtpProofMemory(settings, clock)
	acquire := func(byteCount int64) func() {
		release, err := memory.acquire(context.Background(), byteCount)
		if err != nil {
			t.Fatal(err)
		}
		return release
	}
	first, second := acquire(60), acquire(40)
	type grant struct {
		byteCount int64
		release   func()
		err       error
	}
	grants := make(chan grant, 4)
	wait := func(ctx context.Context, byteCount int64) {
		before := memory.waitCount()
		go func() {
			release, err := memory.acquire(ctx, byteCount)
			grants <- grant{byteCount: byteCount, release: release, err: err}
		}()
		for memory.waitCount() == before {
			time.Sleep(time.Millisecond)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	wait(ctx, 70)
	wait(context.Background(), 30)
	if _, err := memory.acquire(context.Background(), 1); !errors.Is(err, errSmtpProofBusy) {
		t.Fatalf("a wait past the queue: %v", err)
	}
	// 40 free: the wait behind would fit, and does not jump the one ahead
	second()
	if held, waits := memory.heldByteCount(), memory.waitCount(); held != 60 || waits != 2 {
		t.Fatalf("%d octets held, %d waits", held, waits)
	}
	// the one ahead leaves, and the one behind it goes
	cancel()
	for range 2 {
		got := <-grants
		if got.byteCount == 70 && !errors.Is(got.err, context.Canceled) || got.byteCount == 30 && got.err != nil {
			t.Fatalf("the wait for %d: %v", got.byteCount, got.err)
		}
		if got.release != nil {
			defer func() {
				got.release()
				got.release()
				if held := memory.heldByteCount(); held != 0 {
					t.Errorf("%d octets held at the end", held)
				}
			}()
		}
	}
	if held := memory.heldByteCount(); held != 90 {
		t.Fatalf("%d octets held", held)
	}
	wait(context.Background(), 50)
	clock.fire()
	if got := <-grants; !errors.Is(got.err, errSmtpProofBusy) {
		t.Fatalf("a wait past its limit: %v", got.err)
	}
	first()
}
