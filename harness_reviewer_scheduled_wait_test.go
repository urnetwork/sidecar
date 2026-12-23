//go:build !ios_extension && !sidecar_http && !js

// Check failed delivery after the ordinary prompt settles. No provider,
// recipient, external process or sign-in is involved.
package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"
)

// Only the actual failed batch's registered personal action keeps its
// existing reservation. Cancellation and every earlier failure win.
func TestHarnessReviewScheduledWait(t *testing.T) {
	for _, name := range []string{"override", "deny", "next gate", "early", "pause", "cancel host", "cancel wait", "other verdict", "other agent", "wrong action", "wrong run", "closed", "not registered", "expired", "plain failure", "unregistered agent", "early pause"} {
		testHarnessReviewScheduledWait(t, name)
	}
}

// Drive the prompt's normal verification, settlement and idle transition
// against a registered copy of the pending action, using a private clock.
func testHarnessReviewScheduledWait(t *testing.T, name string) {
	t.Helper()
	t.Log(name)
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	start, _, _ := testScheduledExecution(t)
	start.RunId = agent.run.Id()
	start.Deadline = world.clock.Now().Add(3 * time.Hour)
	origin := start.origin()
	origin.clock = world.clock
	if err := origin.begin(start, DefaultProgramSettings()); err != nil {
		t.Fatal(err)
	}
	agent.run.schedule, agent.run.scheduleRestricted = origin, true
	if err := origin.register(agent); err != nil {
		t.Fatal(err)
	}
	defer origin.close()
	runCtx, err := agent.startRun()
	if err != nil {
		t.Fatal(err)
	}
	agent.startAmplifier()
	failed := &HarnessReview{Model: "fixture-judge", Verdict: HarnessReviewVerdict{Severity: "blocker"}}
	agent.reviewer = &harnessDeliveryReviewer{agent: agent, delivered: true, last: failed}
	now := world.clock.Now()
	digest := sha256.Sum256([]byte("an immutable test draft"))
	proof := &DeliveryReviewApproval{RunId: agent.run.Id(), CallId: NewId(), ActionSha256: digest, CreatedMillis: now.UnixMilli(), ExpiresMillis: now.Add(DefaultDeliveryReviewSettings().DeliveryReviewTimeout).UnixMilli()}
	view := HarnessParkedCall{Id: NewId(), AgentId: agent.id, RunId: agent.run.Id(), ApprovalId: NewId(), CallId: "outward", ToolName: "fixture", Row: "K-139", ParkedAt: now, Expires: agent.run.parkPolicy.Load().expiresAt(now, time.UnixMilli(proof.ExpiresMillis))}
	pending, cancel := context.WithCancel(agent.lifeCtx)
	defer cancel()
	entry := &harnessParkedCall{agent: agent, view: view, toolCall: &HarnessPiToolCall{Id: view.CallId},
		pending: pending, cancel: cancel, failedDelivery: failed, reviewRequired: true,
		review: &harnessReviewBinding{failed: failed, digest: digest, review: &harnessReviewAction{approval: proof}}}
	if err := origin.enter(); err != nil {
		t.Fatal(err)
	}
	parked := world.harness.parked
	settle := func(result HarnessParkedOutcome) {
		parked.settle(pending, entry, result, "receipt")
		parked.forget(entry)
		cancel()
		origin.leave(nil)
	}
	keep := false
	switch name {
	case "override", "deny", "pause", "cancel host":
		keep = true
	case "next gate":
		entry.view.Row = "K-86"
		entry.view.Outcome = HarnessParkedChanged
		keep = true
	case "cancel wait":
		cancel()
	case "other verdict":
		entry.failedDelivery = &HarnessReview{}
	case "other agent":
		entry.view.AgentId = NewId()
	case "wrong action":
		proof.ActionSha256[1]++
	case "wrong run":
		proof.RunId = NewId()
	case "closed":
		entry.view.Outcome = HarnessParkedWithdrawn
	case "expired":
		entry.view.Expires = now
	case "unregistered agent":
		origin.life.agents = nil
	}
	if name != "not registered" {
		parked.stateLock.Lock()
		parked.agents[agent.id] = map[Id]*harnessParkedCall{view.Id: entry}
		parked.stateLock.Unlock()
	}
	if name == "early" {
		settle(HarnessParkedRan)
	}
	if name == "early pause" {
		world.clock.Advance(origin.pauseLimit)
		settle(HarnessParkedExpired)
	}
	message := NewHarnessPiUserMessage("Waiting for Dana.", nil, now.UnixMilli())
	var messages []*HarnessPiMessage
	retry, end := agent.verifyAnswer(runCtx, nil, message, &messages)
	if retry || end == nil || end.stopReason != HarnessStopCheckFailed || end.delivery != failed {
		t.Fatal("a failed verdict became success or allowed new work")
	}
	if name == "plain failure" {
		end.delivery = nil
	}
	if keep {
		// The check may settle with a concurrent result waiting to wake it.
		if err := agent.deliverLater(runCtx, "a queued message", false); err != nil {
			t.Fatal(err)
		}
	}
	agent.settle(runCtx, nil, end)
	agent.endRun()
	if agent.Running() || origin.life.reviewFailed != keep {
		t.Fatal("failed agent restarted or the wrong reservation kept it alive")
	}
	ctx, stop := context.WithTimeout(t.Context(), 10*time.Second)
	defer stop()
	expected := ErrProgramScheduledStopped
	if keep {
		if origin.life.pending != 1 || origin.life.outcome != nil {
			t.Fatal("lost the original reservation")
		}
		if _, err := agent.startRun(); !errors.Is(err, ErrProgramScheduledStopped) {
			t.Fatal("new work on failed prompt", err)
		}
		if err := origin.enter(); err != nil {
			t.Fatal("unrelated work", err)
		}
		switch name {
		case "pause":
			world.clock.Advance(origin.pauseLimit)
			settle(HarnessParkedExpired)
			expected = ErrProgramSchedulePausedTimeout
		case "deny":
			settle(HarnessParkedDenied)
		case "cancel host":
			stop()
			expected = context.Canceled
			origin.leave(nil)
			parked.forget(entry)
			cancel()
		default:
			settle(HarnessParkedRan)
		}
		if agent.Running() || origin.life.pending != 1 {
			t.Fatal("a receipt revived the failed agent or closed another reservation")
		}
		origin.leave(nil)
	} else if name == "early pause" {
		expected = ErrProgramSchedulePausedTimeout
	} else if name != "early" {
		if name != "not registered" {
			parked.forget(entry)
		}
		cancel()
		origin.leave(nil)
	}
	if err := origin.wait(ctx); !errors.Is(err, expected) {
		t.Fatal("terminal result", err)
	}
	if err := origin.enter(); !errors.Is(err, ErrProgramScheduleRefused) || origin.life.pending != 0 {
		t.Fatal("resurrected settled occurrence")
	}
}
