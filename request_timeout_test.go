//go:build !js && !ios && !android && !sdk_mobile_bind

package sidecar

// The timeout of a request a person waits for (request_timeout.go) on a clock the test moves: it ends the request, and
// every context made from it, at the timeout of its own work; it stands still while the request waits with an end of its
// own, known here or told by the daemon that works on it (request_timeout_daemon_test.go); and what ends the context it
// is made from ends it too.

import (
	"context"
	"errors"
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
	// Windows' clock stands still for milliseconds, and a wait of none moves no end
	for waiting := time.Now(); time.Since(waiting) <= 0; {
		time.Sleep(time.Millisecond)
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

// A context that ended, whose word to what is made from it is still on its way: it runs nothing it is asked to run then.
type testUntoldContext struct {
	context.Context
	done chan struct{}
}

// See context.Context.
func (self *testUntoldContext) Done() <-chan struct{} {
	return self.done
}

// See context.Context.
func (self *testUntoldContext) Err() error {
	select {
	case <-self.done:
		return context.Canceled
	default:
		return nil
	}
}

// What context.AfterFunc calls for a context of a type of its own.
func (self *testUntoldContext) AfterFunc(func()) func() bool {
	return func() bool { return true }
}

// Whoever asks a request whether it ended is told at once, before any word of the end arrives, as context.WithTimeout's
// answers: of the end of the context it is made from, and of a timeout that leaves no time. Asked and told so, it is done.
func TestRequestTimeoutTellsItsEndAtOnce(t *testing.T) {
	outer := &testUntoldContext{Context: context.Background(), done: make(chan struct{})}
	ctx, cancel := WithRequestTimeout(outer, newPresenceActTestClock(), 30*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		t.Fatalf("a request under way ended with %v", err)
	}
	close(outer.done)
	spent, cancelSpent := WithRequestTimeout(context.Background(), newPresenceActTestClock(), 0)
	defer cancelSpent()
	for _, ended := range []struct {
		name string
		ctx  context.Context
		want error
	}{
		{name: "whose context ended", ctx: ctx, want: context.Canceled},
		{name: "with no time", ctx: spent, want: context.DeadlineExceeded},
	} {
		if err := ended.ctx.Err(); !errors.Is(err, ended.want) {
			t.Errorf("a request %s says that it ended with %v, not %v", ended.name, err, ended.want)
			continue
		}
		select {
		case <-ended.ctx.Done():
		default:
			t.Errorf("a request %s says so and is not done", ended.name)
		}
	}
}
