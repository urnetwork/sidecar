//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// K-40 retains its own progress deadline even when the caller's run has a shorter lifetime.
package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A session refresh may be waiting on a signed response when a revised run limit fires.
func TestAttachedRefreshHonorsChangedRunLimit(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	agent.startDeadline(&harnessInput{requested: world.clock.Now(), text: "in 20 minutes", origin: HarnessPersonOrigin()})
	call := agent.newLoopCall(agent.Run(), &HarnessPiToolCall{Name: "harness_run_wait", Id: "pending"})
	ctx, stop := context.WithTimeout(harnessCallContext(t.Context(), call), 15*time.Second)
	defer stop()
	row := &HarnessWait{Row: "K-40", Cause: HarnessWaitSession, Holds: HarnessWaitHoldsAgent, On: "pending task",
		Deadline: world.clock.Now().Add(time.Hour)}
	refresh := make(chan struct{})
	finished := make(chan error, 1)
	// The initial check returns pending. The refresh has to observe the
	// caller's clock even though the row's own timer is still far away.
	first := true
	read := func(observer context.Context) (time.Duration, error) {
		if first {
			first = false
			return time.Minute, nil
		}
		close(refresh)
		<-observer.Done()
		return 0, observer.Err()
	}
	normalExpiry := errors.New("the row returned its progress default")
	initial := world.clock.TimerCount()
	go func() {
		finished <- waitAttached(ctx, world.clock, row, read, func() error { return normalExpiry })
	}()
	if err := world.clock.AwaitTimers(ctx, initial+3); err != nil {
		t.Fatal("the caller, session and refresh timers must all be active", err)
	}
	world.clock.Advance(time.Minute)
	select {
	case <-refresh:
	case err := <-finished:
		t.Fatal("the refresh did not start", err)
	case <-ctx.Done():
		t.Fatal("no refresh")
	}
	if _, err := agent.changeDeadline(world.clock.Now(), HarnessDeadlineChange{Extend: 5 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(19 * time.Minute)
	if view := world.harness.RunWaits(call.Run().Id()); len(view.Open) != 1 || view.Open[0].Row != "K-40" || !view.Open[0].Deadline.Equal(row.Deadline) {
		t.Fatal("the old clock ended or restarted the session wait", view)
	}
	world.clock.Advance(5 * time.Minute)
	select {
	case err := <-finished:
		if !errors.Is(err, ErrHarnessWaitDeadline) {
			t.Fatal("the run limit must interrupt the outstanding refresh", err)
		}
	case <-ctx.Done():
		t.Fatal("the signed refresh outlived the changed run limit")
	}
	if view := world.harness.RunWaits(call.Run().Id()); len(view.Open) != 0 || view.ByCause[HarnessWaitSession] != 25*time.Minute {
		t.Fatal("the refresh did not settle a single wait", view)
	}
}
