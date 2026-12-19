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
	for _, end := range []string{"progress", "cancel", "revoked"} {
		testAttachedWaitMeter(t, end)
	}
}

// Use a real agent and two registered names. Only the caller's agent can
// see this task. The requesting agent and its session share one clock.
func testAttachedWaitMeter(t *testing.T, action string) {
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
	if action == "revoked" {
		// No intermediate refresh can discover the change. The final
		// observation itself must reject the now-revoked device.
		reader.agents.settings.WatchPassMinInterval = 5 * time.Second
	}
	request := &AttachedTaskWait{Run: sent.Message.Thread.String(), Timeout: 5}
	tools := &AgentsTools{}
	if _, err := tools.taskWait(ctx, reader, "fix", request); !errors.Is(err, errAttachedStale) {
		t.Fatal("read another agent's task", err)
	}
	call := agent.newLoopCall(agent.Run(), &HarnessPiToolCall{Name: "harness_run_wait", Id: "progress"})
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
	if action != "revoked" {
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
	}
	expected := HarnessWaitDeadline
	duration := 5 * time.Second
	if action == "cancel" {
		expected, duration = HarnessWaitCanceled, time.Second
		cancel()
	} else {
		if action == "revoked" {
			env.world.stateLock.Lock()
			delete(env.world.members, env.world.laptop)
			env.world.stateLock.Unlock()
		}
		world.clock.Advance(record.Deadline.Sub(world.clock.Now()))
	}
	select {
	case err = <-done:
	case <-ctx.Done():
		t.Fatal("task wait did not settle")
	}
	if action == "cancel" {
		if !errors.Is(err, context.Canceled) || card != nil {
			t.Fatal("canceled wait delivered a task", err)
		}
	} else if action == "revoked" {
		if err == nil || card != nil {
			t.Fatal("revoked session returned its previous progress")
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

// Running out of observation time is never the signed withdrawal proof.
func TestAttachedWithdrawalStaysPending(t *testing.T) {
	d := newTestAttachedDispatch(t)
	if d.next(t, false) != nil {
		t.Fatal("busy task started")
	}
	card := d.card(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if _, err := d.sender.postPerson(ctx, "", card, &AgentAttachedRun{Op: "stop"}); err != nil {
		t.Fatal(err)
	}
	clock := newHarnessTestClock()
	clock.now = d.sender.agents.clock.Now()
	d.sender.agents.clock = clock
	done := make(chan error, 1)
	go func() { done <- d.sender.awaitWithdrawal(ctx, card.opening) }()
	if err := clock.AwaitTimers(ctx, 2); err != nil {
		t.Fatal(err)
	}
	clock.Advance(d.sender.agents.settings.Attached.WatchTimeout)
	select {
	case err := <-done:
		if !errors.Is(err, errAttachedPending) {
			t.Fatal("missing withdrawal accepted", err)
		}
	case <-ctx.Done():
		t.Fatal("withdrawal observation did not end")
	}
	current := d.card(t)
	if !current.withdrawing || current.started || current.finished() || len(d.origins) != 0 || clock.TimerCount() != 0 {
		t.Fatal("the observer changed a queued task or left a pending timer")
	}
}

// Missing the hook deadline leaves a decision to the terminal.
func TestAttachedPermissionWaitExpires(t *testing.T) {
	d := newTestAttachedDispatch(t)
	if d.next(t, true) == nil {
		t.Fatal("missing task")
	}
	clock := newHarnessTestClock()
	clock.now = d.host.clock.Now()
	d.host.clock = clock
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	var answer string
	go func() {
		var err error
		answer, err = d.host.PermissionFor(ctx, d.relay, "session", "hook", d.sent.Message.Thread, "read", "one", true)
		done <- err
	}()
	if err := clock.AwaitTimers(ctx, 2); err != nil {
		t.Fatal(err)
	}
	clock.Advance(d.local.agents.settings.Attached.PromptRelayTimeout)
	select {
	case err := <-done:
		if err == nil || err.Error() != "permission remains at the session" || answer != "" {
			t.Fatal("permission resolved without a decision", err)
		}
	case <-ctx.Done():
		t.Fatal("relay wait did not end")
	}
	card := d.card(t)
	if card.finished() || card.Prompt == nil || clock.TimerCount() != 0 {
		t.Fatal("the relay closed its task or retained an active timer")
	}
}
