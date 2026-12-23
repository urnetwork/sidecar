//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Waits made away from the Harness's loop (harness_wait_outside.go; DESIGN-COMPUTE §34.5): a run's work takes the run's
// ids, events, meter and clock, other work is held to the register alone, and a held wait keeps its row's deadline.
package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A fetch's wait on clock, a minute at most.
func testOutsideWait(clock Clock) *HarnessWait {
	return &HarnessWait{Row: "K-68", Cause: HarnessWaitProvider, Holds: HarnessWaitHoldsCall, On: "the page at docs.example",
		Deadline: clock.Now().Add(time.Minute)}
}

// Work a tool's call does shows as that call's wait, counts to its run, and ends at a deadline kept in length on the
// run's clock although the tool's part of the device has a clock of its own.
func TestHarnessWaitOutsideServesItsCall(t *testing.T) {
	other := newHarnessTestClock()
	other.Sleep(72 * time.Hour)
	var world *harnessTestWorld
	entered := make(chan struct{})
	var workErr error
	tools := map[string]*HarnessToolSpec{
		"read": harnessLoopTool("read", "", HarnessToolTierRead, func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			_, workErr = waitForWork(ctx, other, testOutsideWait(other), func(ctx context.Context) (struct{}, error) {
				close(entered)
				<-ctx.Done()
				return struct{}{}, ctx.Err()
			})
			return &HarnessToolResult{Text: "cut", Trust: HarnessToolTrusted}, nil
		}),
	}
	world = newHarnessTestWorld(t, nil, tools, nil)
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"first", "read", `{"path":"a"}`}), harnessTextCall("done"))
	harnessPromptIdle(t, agent, "read it")
	<-entered
	var open *HarnessWaitRecord
	for _, record := range world.harness.RunWaits(agent.Run().Id()).Open {
		if record.Row == "K-68" {
			open = record
		}
	}
	if open == nil || open.CallId != "first" || open.RunId != agent.Run().Id() || !open.Deadline.Equal(world.clock.Now().Add(time.Minute)) {
		t.Fatalf("the call's wait is %+v", open)
	}
	world.clock.Advance(time.Minute)
	events := log.until(t, HarnessEventAgentSettled)
	if !errors.Is(workErr, ErrHarnessWaitDeadline) || !errors.Is(workErr, context.Canceled) {
		t.Fatalf("work the deadline cut answered %v", workErr)
	}
	phases := map[string]*HarnessWaitRecord{}
	for _, event := range events {
		if record := event.Wait(); record != nil && record.Row == "K-68" {
			phases[record.Phase] = record
		}
	}
	end := phases[HarnessWaitPhaseEnd]
	if phases[HarnessWaitPhaseStart] == nil || end == nil || end.Ended != HarnessWaitDeadline || end.DurationMs != time.Minute.Milliseconds() {
		t.Fatalf("the wait's events are %+v", phases)
	}
	if spent := world.harness.RunWaits(agent.Run().Id()).ByCause[HarnessWaitProvider]; spent < time.Minute {
		t.Fatalf("the run's meter holds %s of provider time", spent)
	}
}

// A change of what a wait watches that comes just before the wait begins ends it no more than one during it: it begins
// on the channel it is given next. A planned restart of the gateway else cuts the call it waits for (K-43).
func TestHarnessWaitAsksAgainBeforeItBegins(t *testing.T) {
	clock := newHarnessTestClock()
	changed, next := make(chan struct{}), make(chan struct{})
	close(changed)
	asked, began := 0, false
	wait := testOutsideWait(clock)
	wait.again = func() <-chan struct{} {
		if asked++; asked == 1 {
			return next
		}
		return nil
	}
	wait.begin = func() {
		began = true
		close(next)
	}
	if err := WaitRegistered(t.Context(), clock, wait, changed, nil); err != nil || !began || asked != 2 {
		t.Fatalf("the wait ended with %v, begun %t, asked again %d times", err, began, asked)
	}
}

// With no run the wait is still held to its row and its deadline, its work is joined, an answer that came stands, and
// work that panics panics its caller.
func TestHarnessWaitOutsideOfAnyRun(t *testing.T) {
	clock := newHarnessTestClock()
	answer, err := waitForWork(t.Context(), clock, testOutsideWait(clock), func(context.Context) (string, error) { return "page", nil })
	if err != nil || answer != "page" {
		t.Fatalf("answered %q, %v", answer, err)
	}
	refused := errors.New("no such page")
	if _, err := waitForWork(t.Context(), clock, testOutsideWait(clock), func(context.Context) (string, error) { return "", refused }); err != refused {
		t.Fatalf("work's own error came back as %v", err)
	}

	ended := false
	done := make(chan error, 1)
	entered := make(chan struct{})
	go func() {
		_, err := waitForWork(t.Context(), clock, testOutsideWait(clock), func(ctx context.Context) (string, error) {
			close(entered)
			<-ctx.Done()
			ended = true
			return "", refused
		})
		done <- err
	}()
	<-entered
	clock.Advance(time.Minute)
	if err := <-done; !errors.Is(err, ErrHarnessWaitDeadline) || !errors.Is(err, refused) || err.Error() != refused.Error() || !ended {
		t.Fatalf("at the deadline %v, joined %t", err, ended)
	}

	for name, mutate := range map[string]func(*HarnessWait){
		"row":   func(w *HarnessWait) { w.Row = "K-0" },
		"cause": func(w *HarnessWait) { w.Cause = HarnessWaitPerson },
		"holds": func(w *HarnessWait) { w.Holds = HarnessWaitHoldsRun },
		"on":    func(w *HarnessWait) { w.On = "" },
	} {
		wait := testOutsideWait(clock)
		mutate(wait)
		started := false
		_, err := waitForWork(t.Context(), clock, wait, func(context.Context) (string, error) { started = true; return "", nil })
		if !errors.Is(err, ErrHarnessWaitInvalid) || started {
			t.Fatalf("a wait with another %s started its work (%t): %v", name, started, err)
		}
	}
	if err := WaitRegistered(t.Context(), clock, nil, nil, nil); !errors.Is(err, ErrHarnessWaitInvalid) {
		t.Fatalf("no wait at all: %v", err)
	}

	defer func() {
		if recover() != "broken" {
			t.Fatal("work's panic did not reach its caller")
		}
	}()
	waitForWork(t.Context(), clock, testOutsideWait(clock), func(context.Context) (string, error) { panic("broken") })
}

// A caller that had stopped before the wait hears so from the work itself, in its own words.
func TestHarnessWaitOutsideAfterItsCaller(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	clock := newHarnessTestClock()
	stopped := errors.New("the fetch was stopped")
	_, err := waitForWork(ctx, clock, testOutsideWait(clock), func(ctx context.Context) (string, error) {
		if ctx.Err() == nil {
			t.Error("the work's context is still live")
		}
		return "", stopped
	})
	if err != stopped {
		t.Fatalf("answered %v", err)
	}
}

// A wait nothing sits in is checked as any other: it needs its row's deadline, and is over at it.
func TestHarnessWaitHeld(t *testing.T) {
	clock := newHarnessTestClock()
	outbox := &HarnessWait{Row: "K-82", Cause: HarnessWaitProvider, Holds: HarnessWaitHoldsCall, On: "the feedback service"}
	if _, err := HoldWait(outbox, clock.Now()); !errors.Is(err, ErrHarnessWaitInvalid) {
		t.Fatalf("a row with a deadline was held without one: %v", err)
	}
	outbox.Deadline = clock.Now().Add(7 * 24 * time.Hour)
	held, err := HoldWait(outbox, clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	if held.Default != harnessWaitRegister["K-82"].atDeadline || !held.Started.Equal(clock.Now()) {
		t.Fatalf("the held wait is %+v", held)
	}
	if held.Over(outbox.Deadline.Add(-time.Nanosecond)) || !held.Over(outbox.Deadline) {
		t.Fatal("the held wait ends at another time than its deadline")
	}
	inbox := &HarnessWait{Row: "K-62", Cause: HarnessWaitDevice, Holds: HarnessWaitHoldsCall, On: "scout's run to open again"}
	if held, err = HoldWait(inbox, clock.Now()); err != nil {
		t.Fatal(err)
	}
	if held.Over(clock.Now().Add(365 * 24 * time.Hour)) {
		t.Fatal("a wait with no deadline ended")
	}
	inbox.Cause = HarnessWaitPerson
	if _, err := HoldWait(inbox, clock.Now()); !errors.Is(err, ErrHarnessWaitInvalid) {
		t.Fatalf("a held wait of another cause: %v", err)
	}
}
