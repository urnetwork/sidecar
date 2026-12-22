package main

import (
	"context"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A gateway whose calls in flight end when the test says so.
type testUrDrain struct {
	draining chan struct{}
	ended    chan struct{}
}

func newTestUrDrain() *testUrDrain {
	return &testUrDrain{draining: make(chan struct{}), ended: make(chan struct{})}
}

func (self *testUrDrain) RunningCalls() int {
	return 1
}

func (self *testUrDrain) Drain(ctx context.Context) int {
	close(self.draining)
	select {
	case <-self.ended:
		return 0
	case <-ctx.Done():
		return 1
	}
}

// Waits for done, failing the test by its guard.
func awaitTestUrDrain(t *testing.T, what string, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s never came", what)
	}
}

// A planned restart (DESIGN-COMPUTE §8.5): after the signal, what the daemon serves on, its networks, engine and
// upstream connections, runs until the gateway's calls in flight have ended, and ends then.
func TestDaemonServesUntilTheGatewayDrains(t *testing.T) {
	gateway := newTestUrDrain()
	stopping, signal := context.WithCancel(context.Background())
	defer signal()
	serving, stop := urDaemonServingContext(stopping, func(ctx context.Context) {
		drainUrDaemonGateway(ctx, gateway, sidecar.NewNoopLogger())
	})
	defer stop()
	signal()
	awaitTestUrDrain(t, "the drain", gateway.draining)
	if err := serving.Err(); err != nil {
		t.Fatalf("the daemon stopped serving with a call in flight: %v", err)
	}
	close(gateway.ended)
	awaitTestUrDrain(t, "the serving context's end", serving.Done())
}

// A daemon that ends without a signal, on an error or an idle exit, ends its serving context at once and its drain with
// it.
func TestDaemonStopEndsTheDrain(t *testing.T) {
	gateway := newTestUrDrain()
	stopping, signal := context.WithCancel(context.Background())
	defer signal()
	drained := make(chan struct{})
	serving, stop := urDaemonServingContext(stopping, func(ctx context.Context) {
		defer close(drained)
		drainUrDaemonGateway(ctx, gateway, sidecar.NewNoopLogger())
	})
	signal()
	awaitTestUrDrain(t, "the drain", gateway.draining)
	stop()
	awaitTestUrDrain(t, "the drain's end", drained)
	if serving.Err() == nil {
		t.Fatal("the daemon still serves after its stop")
	}
}
