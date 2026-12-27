//go:build !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

// A caller's timeout of a request (request_timeout.go) over a real daemon's socket, whose tests run where daemon_test.go's do.

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"
)

// A call at the daemon's socket whose request waits, for a person or a held base, is given up by neither end: the daemon
// says that the bound stands still, the caller's own timeout stands still with it, and both run on once the wait ended.
// The method's own notifications reach the caller alone.
func TestCallersTimeoutStandsStillWhileTheDaemonsRequestWaits(t *testing.T) {
	started := startTestDaemon(t, nil)
	answered, goOn := make(chan struct{}), make(chan struct{})
	answer, finish := sync.OnceFunc(func() { close(answered) }), sync.OnceFunc(func() { close(goOn) })
	// a test that fails leaves no handler behind for the daemon's end to wait for
	defer finish()
	defer answer()
	awaited := func(events chan struct{}, what string) {
		t.Helper()
		select {
		case <-events:
		case <-time.After(testScaled(10 * time.Second)):
			t.Fatalf("the caller never heard that %s", what)
		}
	}
	register := func(name string, handler func(ctx context.Context, call *DaemonCall) (any, error)) {
		if err := started.daemon.RegisterMethod(&DaemonMethod{Name: name, Handler: handler}); err != nil {
			t.Fatal(err)
		}
	}
	register("synthetic.save", func(ctx context.Context, call *DaemonCall) (any, error) {
		resume := pauseRequest(ctx)
		<-answered
		resume()
		if err := call.Notify("synthetic.progress", "nearly"); err != nil {
			return nil, err
		}
		<-goOn
		return "saved", nil
	})
	register("synthetic.hang", func(ctx context.Context, call *DaemonCall) (any, error) {
		pauseRequest(ctx)()
		<-ctx.Done()
		return nil, ctx.Err()
	})
	clock := newPresenceActTestClock()
	type outcome struct {
		answer   string
		notified []string
		err      error
	}
	call := func(method string) (chan *outcome, chan struct{}, chan struct{}) {
		watched, paused, resumed := testWatchedRequest(context.Background())
		client := dialTestDaemon(t, started, DaemonModeControl)
		outcomes := make(chan *outcome, 1)
		ctx, cancel := WithRequestTimeout(watched, clock, 30*time.Second)
		go func() {
			defer cancel()
			called := &outcome{}
			called.err = client.CallNotified(ctx, method, nil, false, &called.answer, func(method string, params json.RawMessage) {
				called.notified = append(called.notified, method)
			})
			outcomes <- called
		}()
		return outcomes, paused, resumed
	}

	outcomes, paused, resumed := call("synthetic.save")
	awaited(paused, "its request waits")
	clock.advance(time.Hour)
	answer()
	awaited(resumed, "its request goes on")
	clock.advance(30*time.Second - time.Millisecond)
	finish()
	if called := <-outcomes; called.err != nil || called.answer != "saved" || len(called.notified) != 1 || called.notified[0] != "synthetic.progress" {
		t.Fatalf("a call whose request waited an hour: %+v", called)
	}

	// the daemon's own work stays bounded: a request that waited no longer and hangs is given up
	outcomes, paused, resumed = call("synthetic.hang")
	awaited(paused, "its second request waits")
	awaited(resumed, "its second request goes on")
	clock.advance(30 * time.Second)
	if called := <-outcomes; !errors.Is(called.err, context.DeadlineExceeded) {
		t.Fatalf("a call whose request hung ended with %v", called.err)
	}
}
