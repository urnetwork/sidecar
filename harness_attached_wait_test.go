//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"
)

// The agent owns a single visible K-40 wait through all observations of
// the signed thread. Cancellation cannot deliver a partial answer.
func TestAttachedWaitMeter(t *testing.T) {
	for _, cancel := range []bool{false, true} {
		testAttachedWaitMeter(t, cancel)
	}
}

// Use a real agent and two registered names. Only the caller's agent can
// see this task. The requesting agent and its session share one clock.
func testAttachedWaitMeter(t *testing.T, interrupted bool) {
	t.Helper()
	env := newTestAgentThreadEnv(t)
	ctx, stop := context.WithTimeout(t.Context(), 10*time.Second)
	defer stop()
	prepared, err := env.laptop.prepareSend(ctx, &AgentSendArgs{From: "orchestrator", To: "fix"}, false, AgentMessageKindRun)
	if err != nil {
		t.Fatal(err)
	}
	prepared.message.Run = &AgentAttachedRun{Op: "request", Offer: agentCardIdText(env.world.laptop) + "/session",
		Model: "harness/claude/claude-opus-5-5", Effort: "max", Task: "read"}
	id, err := NewAgentMessageId()
	if err != nil {
		t.Fatal(err)
	}
	sent, err := env.laptop.landPrepared(ctx, prepared, id)
	if err != nil {
		t.Fatal(err)
	}
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	reader := testAttachedVault(t, env.laptop)
	reader.agents.clock = world.clock
	reader.agents.settings.WatchPassMinInterval = time.Second
	request := &AttachedTaskWait{Run: sent.Message.Thread.String(), Timeout: 5}
	tools := &AgentsTools{}
	if _, err := tools.taskWait(ctx, reader, "fix", request); !errors.Is(err, errAttachedStale) {
		t.Fatal("read another agent's task", err)
	}
	call := &HarnessCall{agent: agent, agentId: agent.Id(), run: agent.Run(), toolName: "harness_run_wait", toolCallId: "progress"}
	operation, cancel := context.WithCancel(harnessCallContext(ctx, call))
	defer cancel()
	events := harnessCollect(t, agent)
	initial := world.clock.TimerCount()
	done := make(chan error, 1)
	var card *attachedCard
	go func() {
		var err error
		card, err = tools.taskWait(operation, reader, "orchestrator", request)
		done <- err
	}()
	if err := world.clock.AwaitTimers(ctx, initial+1); err != nil {
		t.Fatal("no task timer", err)
	}
	observed := world.harness.RunWaits(call.Run().Id())
	if len(observed.Open) != 1 {
		t.Fatal("attached task is missing its registered K-40 wait")
	}
	record := observed.Open[0]
	if record.Row != "K-40" || record.Cause != HarnessWaitSession || record.Holds != HarnessWaitHoldsAgent ||
		record.CallId != call.ToolCallId() || record.Default != "the progress so far" || record.Deadline != world.clock.Now().Add(5*time.Second) {
		t.Fatal("wrong wait", record)
	}
	events.until(t, HarnessEventWait)
	if err := world.clock.AwaitTimers(ctx, initial+2); err != nil {
		t.Fatal("no task poll", err)
	}
	world.clock.Advance(time.Second)
	if err := world.clock.AwaitTimers(ctx, initial+2); err != nil {
		t.Fatal("no second poll", err)
	}
	again := world.harness.RunWaits(call.Run().Id())
	if len(again.Open) != 1 || again.Open[0].Id != record.Id {
		t.Fatal("ordinary observations split a single wait")
	}
	expected := HarnessWaitDeadline
	duration := 5 * time.Second
	if interrupted {
		expected, duration = HarnessWaitCanceled, time.Second
		cancel()
	} else {
		world.clock.Advance(4 * time.Second)
	}
	select {
	case err = <-done:
	case <-ctx.Done():
		t.Fatal("task wait did not settle")
	}
	if interrupted {
		if !errors.Is(err, context.Canceled) || card != nil {
			t.Fatal("canceled wait delivered a task", err)
		}
	} else if err != nil || card == nil || card.opening.Message.Id != id || card.Prompt != nil {
		t.Fatal("deadline did not report this task's progress", err)
	}
	finished := events.until(t, HarnessEventWait)
	end := finished[len(finished)-1].Wait()
	closed := world.harness.RunWaits(call.Run().Id())
	if end == nil || end.Id != record.Id || end.Ended != expected ||
		len(closed.Open) != 0 || closed.ByCause[HarnessWaitSession] != duration || world.clock.TimerCount() != initial {
		t.Fatal("wrong terminal wait", end, closed)
	}
}
