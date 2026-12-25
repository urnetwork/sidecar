//go:build !js && !ios && !android && !sdk_mobile_bind

package sidecar

// The timeout of a request a person waits for (request_timeout.go) on a clock the test moves: it ends the request, and
// every context made from it, at the timeout of its own work; it stands still while the request waits with an end of its
// own, whether that is known here or the daemon says so of the call it works on; and what ends the context it is made
// from ends it too.

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"
)

// ctx, whose request's waits are handed over: one receive from paused as each begins, one from resumed as it ends.
func testWatchedRequest(ctx context.Context) (watched context.Context, paused chan struct{}, resumed chan struct{}) {
	paused, resumed = make(chan struct{}, 4), make(chan struct{}, 4)
	return withRequestPause(ctx, func() func() {
		paused <- struct{}{}
		return func() { resumed <- struct{}{} }
	}), paused, resumed
}

// The request ends at its timeout and not before, as past its deadline, with every context made from it.
func TestRequestTimeoutEndsTheRequest(t *testing.T) {
	clock := newPresenceActTestClock()
	ctx, cancel := WithRequestTimeout(context.Background(), clock, 30*time.Second)
	defer cancel()
	inner, cancelInner := context.WithCancel(ctx)
	defer cancelInner()
	clock.advance(30*time.Second - time.Millisecond)
	if err := ctx.Err(); err != nil {
		t.Fatalf("the request ended before its timeout: %v", err)
	}
	clock.advance(time.Millisecond)
	<-inner.Done()
	if !errors.Is(ctx.Err(), context.DeadlineExceeded) || !errors.Is(inner.Err(), context.DeadlineExceeded) {
		t.Fatalf("the request ended with %v, and one made from it with %v", ctx.Err(), inner.Err())
	}
	// what ended stays as it ended
	cancel()
	if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatalf("an ended request's error became %v", ctx.Err())
	}
}

// While the request waits with an end of its own its timeout stands still, that of a request it is made within too, and
// the rest of its own work's time runs once the wait ended.
func TestRequestTimeoutStandsStillWhileTheRequestWaits(t *testing.T) {
	clock := newPresenceActTestClock()
	outer, cancelOuter := WithRequestTimeout(context.Background(), clock, 40*time.Second)
	defer cancelOuter()
	inner, cancelInner := WithRequestTimeout(outer, clock, 30*time.Second)
	defer cancelInner()
	clock.advance(10 * time.Second)
	resume := pauseRequest(inner)
	clock.advance(time.Hour)
	if inner.Err() != nil || outer.Err() != nil {
		t.Fatalf("a waiting request ended with %v, the one it is made within with %v", inner.Err(), outer.Err())
	}
	resume()
	clock.advance(20*time.Second - time.Millisecond)
	if inner.Err() != nil {
		t.Fatalf("the request ended before the rest of its work's time passed: %v", inner.Err())
	}
	clock.advance(time.Millisecond)
	if !errors.Is(inner.Err(), context.DeadlineExceeded) || outer.Err() != nil {
		t.Fatalf("past its own work's time the request ended with %v, the one it is made within with %v", inner.Err(), outer.Err())
	}
	clock.advance(10 * time.Second)
	if !errors.Is(outer.Err(), context.DeadlineExceeded) {
		t.Fatalf("the outer request ended with %v", outer.Err())
	}
}

// A request names the time it ends at if it waits no more, a sooner end of the context it is made from before its own,
// and none of its own while it waits, so that a dial or a read made after a long wait has the time that is left.
func TestRequestTimeoutNamesTheEndThatStands(t *testing.T) {
	ctx, cancel := WithRequestTimeout(context.Background(), nil, time.Hour)
	defer cancel()
	first, bounded := ctx.Deadline()
	if left := time.Until(first); !bounded || left <= 0 || time.Hour < left {
		t.Fatalf("an hour's request names an end %v away (bounded %t)", left, bounded)
	}
	resume := pauseRequest(ctx)
	if end, bounded := ctx.Deadline(); bounded {
		t.Fatalf("a waiting request names an end: %v", end)
	}
	resume()
	if second, bounded := ctx.Deadline(); !bounded || !second.After(first) {
		t.Fatalf("after its wait the request ends at %v (bounded %t), before it at %v", second, bounded, first)
	}
	sooner, cancelSooner := context.WithTimeout(context.Background(), time.Minute)
	defer cancelSooner()
	inner, cancelInner := WithRequestTimeout(sooner, nil, time.Hour)
	defer cancelInner()
	want, _ := sooner.Deadline()
	if end, bounded := inner.Deadline(); !bounded || !end.Equal(want) {
		t.Fatalf("a request made within a minute's ends at %v (bounded %t), not %v", end, bounded, want)
	}
}

// What ends the context a request is made from ends the request, a context that ended already at once, and its own cancel
// ends it as cancelled; no time that passes later changes that.
func TestRequestTimeoutEndsWithItsContext(t *testing.T) {
	clock := newPresenceActTestClock()
	outer, cancelOuter := context.WithCancel(context.Background())
	ctx, cancel := WithRequestTimeout(outer, clock, 30*time.Second)
	defer cancel()
	// a wait under way holds the timeout, not the end
	defer pauseRequest(ctx)()
	cancelOuter()
	<-ctx.Done()
	if !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatalf("the request ended with %v", ctx.Err())
	}
	late, cancelLate := WithRequestTimeout(outer, clock, 30*time.Second)
	defer cancelLate()
	if !errors.Is(late.Err(), context.Canceled) {
		t.Fatalf("a request made from an ended context answers %v", late.Err())
	}
	left, cancelLeft := WithRequestTimeout(context.Background(), clock, 30*time.Second)
	cancelLeft()
	clock.advance(time.Hour)
	if !errors.Is(left.Err(), context.Canceled) {
		t.Fatalf("a request its caller left ended with %v", left.Err())
	}
}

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
