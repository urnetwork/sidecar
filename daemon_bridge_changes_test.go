//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// A clock whose waits passed already.
type testForwardingPassedClock struct {
	Clock
}

// Answers at once with the time it is.
func (self testForwardingPassedClock) After(time.Duration) <-chan time.Time {
	passed := make(chan time.Time, 1)
	passed <- self.Now()
	return passed
}

// A caller of the forwarding changes is answered at once with the change it has not heard of, waits for the next one,
// and is let go as its session ends or the wait's bound passes.
func TestForwardingChangesAnswersAtTheNextChange(t *testing.T) {
	world := newTestForwardingWorld(t)
	change := func(ctx context.Context, after uint64, session <-chan struct{}) (uint64, error) {
		params, err := json.Marshal(&DaemonForwardingChangesParams{After: after})
		if err != nil {
			t.Fatal(err)
		}
		reply, err := daemonForwardingChanges(ctx, &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl}, Params: params,
			NetworkId: world.networkId(), Sidecar: world.sidecar, SessionDone: session})
		if err != nil {
			return 0, err
		}
		return reply.Change, nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	// the setup installed is a change the caller has not heard of
	now, err := change(ctx, 0, nil)
	if err != nil || now == 0 {
		t.Fatalf("the first answer: %d, %v", now, err)
	}
	type answer struct {
		change uint64
		err    error
	}
	answered := make(chan answer, 1)
	go func() {
		next, err := change(ctx, now, nil)
		answered <- answer{change: next, err: err}
	}()
	awaitTestParked(t, "a wait with nothing new", "select", "daemonForwardingChanges", answered)
	world.sidecar.forwardingChanged()
	if got := <-answered; got.err != nil || got.change != now+1 {
		t.Fatalf("the wait answered %d, %v, want %d", got.change, got.err, now+1)
	}
	ended := make(chan struct{})
	close(ended)
	if _, err := change(ctx, now+1, ended); !errors.Is(err, errDaemonForwardingSessionEnded) {
		t.Fatalf("a wait whose session ended: %v", err)
	}
	world.sidecar.clock = testForwardingPassedClock{Clock: world.sidecar.clock}
	if same, err := change(ctx, now+1, nil); err != nil || same != now+1 {
		t.Fatalf("a wait at its bound: %d, %v", same, err)
	}
}
