//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"testing"
	"time"
)

// A person stops a held model turn. The other device's next status must
// reflect the stopped agent, even though no final model response arrived.
func TestHarnessPublishesIdleAfterPersonStopsTurn(t *testing.T) {
	env := newTestAgentStatusEnv(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	router := newHarnessScriptedRouter(t)
	response := harnessTextCall("The synthetic inventory is ready.")
	response.release = make(chan struct{})
	router.script(response)
	world := newHarnessTestWorld(t, router, nil, &HarnessArgs{
		TurnHooks: map[string]HarnessTurnHook{agentsTurnHookName: agentsHarnessTurnHook},
	})
	agent := world.agent(t, &HarnessAgentSpec{Name: "fix"})
	events := harnessCollect(t, agent)
	checkStatus := func(state AgentState, activity string, version uint64) {
		t.Helper()
		select {
		case write := <-env.written:
			if write.name != "fix" || write.err != nil {
				t.Fatalf("publish the stopped agent's status: %s, %v", write.name, write.err)
			}
		case <-ctx.Done():
			t.Fatalf("wait for the phone's next status: %v", ctx.Err())
		}
		read, err := env.phone.Status(ctx, "fix")
		if err != nil || read == nil || read.Status == nil {
			t.Fatalf("read the status on the other device: %v", err)
		}
		if !read.Trusted || read.WriterSidecarId != env.world.laptop || read.Status.RunId != agent.Run().Id() || read.Version != version {
			t.Fatalf("the phone read a status from another writer, run or version: %+v", read)
		}
		if read.State != state || read.Status.State != state || read.Status.Activity != activity {
			t.Fatalf("phone status version %d is %s (%q), want %s (%q)", read.Version, read.State, read.Status.Activity, state, activity)
		}
	}
	if err := agent.Prompt(ctx, "Review the synthetic inventory.", nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-router.called:
	case <-ctx.Done():
		t.Fatalf("wait for the held model call: %v", ctx.Err())
	}
	checkStatus(AgentStateWorking, "working on a turn", 1)
	agent.Abort()
	settlement := events.until(t, HarnessEventAgentSettled)
	last := settlement[len(settlement)-1]
	var aborted bool
	if !last.Decode("aborted", &aborted) || !aborted || harnessStopReason(last) != HarnessStopAborted {
		t.Fatal("the person did not stop the held turn")
	}
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatalf("wait for the stopped native run: %v", err)
	}
	// A refresh gives the old writer a chance to publish what it still thinks
	// the agent is doing, and a pending settlement is due by this point too.
	env.world.timers.Advance(env.world.settings.StatusRefreshInterval)
	env.writer.signal()
	checkStatus(AgentStateIdle, "idle", 2)
}
