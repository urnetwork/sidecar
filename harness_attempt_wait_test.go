//go:build !ios_extension && !sidecar_http && !js

// Verify attempt limits, settlement and the parent's return to its slot.
package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Exercise the real lifetime, work queue, meter and idle publication while
// keeping the simulated writer under the test's control.
func testStartAttempt(t *testing.T, world *harnessTestWorld, name string) (*harnessAttempt, context.Context) {
	t.Helper()
	child := world.agent(t, &HarnessAgentSpec{Name: name, attemptDir: "/tmp/ur-attempt-" + name}).(*harnessAgent)
	ctx, err := child.startRun()
	if err != nil {
		t.Fatal(err)
	}
	item := &harnessAttempt{agent: child, idle: child.idle, receipt: HarnessAttempt{Status: "running"}}
	t.Cleanup(func() {
		select {
		case <-item.idle:
		default:
			child.releaseWorkSlot()
			child.endRun()
		}
	})
	return item, ctx
}

// A late writer can still record both a charge and a passing verdict.
func testFinishAttempt(item *harnessAttempt, cost uint64) {
	child := item.agent
	child.stateLock.Lock()
	child.lastStopReason = HarnessStopEnded
	child.lastCheckPassed = true
	child.meter.usage.ChargeNanoUsd = cost
	child.stateLock.Unlock()
	child.releaseWorkSlot()
	child.endRun()
}

// K-32 holds just the parent for the entire set. All pending prompts
// must be canceled before joining even the first stalled writer.
func TestHarnessAttemptsWaitLimit(t *testing.T) {
	for _, scenario := range []string{"default", "configured", "earlier", "canceled", "lost-session"} {
		t.Logf("K-32 case %s", scenario)
		func() {
			settings := DefaultHarnessSettings()
			settings.AgentConcurrentCount = 1
			if settings.AgentWaitTimeout != 10*time.Minute {
				t.Fatal(settings.AgentWaitTimeout)
			}
			if scenario == "configured" {
				settings.AgentWaitTimeout = 37 * time.Second
			}
			if scenario == "earlier" {
				settings.AgentWaitTimeout = time.Hour
			}
			world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Settings: settings})
			parent := world.agent(t, &HarnessAgentSpec{Name: "lead"}).(*harnessAgent)
			start := world.clock.Now()
			if scenario == "earlier" {
				parent.startDeadline(&harnessInput{requested: start, text: "in 20 minutes", origin: HarnessPersonOrigin()})
			}
			if err := parent.takeWorkSlot(t.Context()); err != nil {
				t.Fatal(err)
			}
			defer parent.releaseWorkSlot()
			first, _ := testStartAttempt(t, world, "one")
			testFinishAttempt(first, 11)
			late, lateCtx := testStartAttempt(t, world, "two")
			queued, queuedCtx := testStartAttempt(t, world, "three")
			if parent.workCapacity() != late.agent.workCapacity() || cap(parent.workCapacity()) != 1 {
				t.Fatal("not competing for the same single slot")
			}
			log := harnessCollect(t, parent)
			leaseCtx, revoke := context.WithCancel(t.Context())
			defer revoke()
			lease := &harnessSessionLease{ctx: leaseCtx}
			ctx, cancel := lease.lifetime()
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- parent.awaitAttempts(ctx, []*harnessAttempt{first, late, queued}) }()
			events := log.until(t, HarnessEventWait)
			opened := events[len(events)-1].Wait()
			if opened == nil || opened.Row != "K-32" || opened.Holds != HarnessWaitHoldsAgent || opened.Phase != HarnessWaitPhaseStart || !opened.Deadline.Equal(start.Add(settings.AgentWaitTimeout)) {
				t.Fatalf("aggregate wait %+v", opened)
			}
			if len(parent.workCapacity()) != 0 {
				t.Fatal("parent retained the only slot")
			}
			if err := late.agent.takeWorkSlot(lateCtx); err != nil {
				t.Fatal(err)
			}
			var want error
			switch scenario {
			case "earlier":
				world.clock.Advance(20 * time.Minute)
				want = ErrHarnessWaitDeadline
			case "canceled":
				cancel()
				want = context.Canceled
			case "lost-session":
				revoke()
				want = context.Canceled
			default:
				world.clock.Advance(settings.AgentWaitTimeout)
			}
			for _, pending := range []context.Context{lateCtx, queuedCtx} {
				select {
				case <-pending.Done():
				case <-time.After(20 * time.Second):
					t.Fatal("unfinished prompt not aborted before the join")
				}
			}
			select {
			case err := <-done:
				t.Fatalf("returned before the writers stopped: %v", err)
			default:
			}
			testFinishAttempt(queued, 33)
			testFinishAttempt(late, 22)
			select {
			case err := <-done:
				if !errors.Is(err, want) {
					t.Fatalf("error %v, wanted %v", err, want)
				}
			case <-time.After(20 * time.Second):
				t.Fatal("parent failed to resume")
			}
			events = log.until(t, HarnessEventWait)
			ended := events[len(events)-1].Wait()
			if ended == nil || ended.Id != opened.Id || ended.Phase != HarnessWaitPhaseEnd || ended.Row != "K-32" {
				t.Fatalf("extra or missing aggregate wait %+v", ended)
			}
			if late.passed() || queued.passed() || late.receipt.Status != "failed" || queued.receipt.Status != "failed" || first.passed() != (want == nil) {
				t.Fatalf("eligibility first %t late %t queued %t", first.passed(), late.passed(), queued.passed())
			}
			if first.receipt.NanoUsd != 11 || late.receipt.NanoUsd != 22 || queued.receipt.NanoUsd != 33 {
				t.Fatalf("charges %+v %+v %+v", first.receipt, late.receipt, queued.receipt)
			}
			if want == nil && len(parent.workCapacity()) != 1 {
				t.Fatal("parent lost its slot")
			}
		}()
	}
}

// A zero or boundary timestamp cannot stand in for a timely settlement.
// Another owner's close between a successful check and sealing also rejects it.
func TestHarnessAttemptsRequireSettlement(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	item, _ := testStartAttempt(t, world, "one")
	testFinishAttempt(item, 9)
	child := item.agent
	now := world.clock.Now()
	limit := now.Add(time.Nanosecond)
	if item.settledBefore(now) || !item.settledBefore(limit) {
		t.Fatal("incorrect strict cutoff")
	}
	child.stateLock.Lock()
	child.attemptIdleAt = time.Time{}
	child.stateLock.Unlock()
	if item.settledBefore(limit) {
		t.Fatal("accepted a missing settlement")
	}
	child.stateLock.Lock()
	child.attemptIdleAt = now
	child.stateLock.Unlock()
	if !item.settledBefore(limit) {
		t.Fatal("lost the eligible verdict")
	}
	child.Close()
	item.sealed = item.close()
	if item.sealed || item.passed() || item.receipt.NanoUsd != 9 {
		t.Fatalf("accepted external teardown or lost the charge: %+v", item.receipt)
	}
}
