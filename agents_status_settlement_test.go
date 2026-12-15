//go:build !ios_extension && !sidecar_http && !js

// A native Harness publishes idle only after its last queued turn settles.
package sidecar

import (
	"context"
	"testing"
	"time"
)

// Held model replies and the status writer's clock expose both active turns and
// the status the independent reader sees after the prompt has settled.
func TestHarnessPublishesIdleAfterFinalTurn(t *testing.T) {
	env := newTestAgentStatusEnv(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	router := newHarnessScriptedRouter(t)
	first, followUp := harnessTextCall("The inventory is ready."), harnessTextCall("The review is complete.")
	first.release, followUp.release = make(chan struct{}), make(chan struct{})
	router.script(first, followUp)
	world := newHarnessTestWorld(t, router, nil, &HarnessArgs{
		TurnHooks: map[string]HarnessTurnHook{agentsTurnHookName: agentsHarnessTurnHook},
	})
	agent := world.agent(t, &HarnessAgentSpec{Name: "fix"})

	awaitCall := func() {
		t.Helper()
		select {
		case <-router.called:
		case <-ctx.Done():
			t.Fatalf("wait for the native model call: %v", ctx.Err())
		}
	}
	checkPublished := func(state AgentState, activity string, version uint64) {
		t.Helper()
		select {
		case written := <-env.written:
			if written.err != nil || written.name != "fix" {
				t.Fatalf("write the agent status: %v", written.err)
			}
		case <-ctx.Done():
			t.Fatalf("wait for the phone's next agent status: %v", ctx.Err())
		}
		read, err := env.phone.Status(ctx, "fix")
		if err != nil || read == nil || read.Status == nil {
			t.Fatalf("read the agent's status on the phone: %v", err)
		}
		if read.State != state || read.Status.Activity != activity || read.Version != version ||
			read.Status.RunId != agent.Run().Id() || read.WriterSidecarId != env.world.laptop || !read.Trusted {
			t.Fatalf("phone status version %d is %s (%q), want version %d %s (%q)", read.Version, read.State, read.Status.Activity, version, state, activity)
		}
	}

	if err := agent.Prompt(ctx, "Inspect the inventory.", nil); err != nil {
		t.Fatal(err)
	}
	awaitCall()
	checkPublished(AgentStateWorking, "working on a turn", 1)
	agent.FollowUp("Review the inventory.")
	close(first.release)
	awaitCall()
	env.world.timers.Advance(env.world.settings.StatusMinInterval)
	env.writer.signal()
	checkPublished(AgentStateWorking, "working on a turn", 2)
	if !agent.Running() {
		t.Fatal("the queued turn settled before its held response was released")
	}

	close(followUp.release)
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	env.world.timers.Advance(env.world.settings.StatusMinInterval)
	env.writer.signal()
	checkPublished(AgentStateIdle, "idle", 3)
}
