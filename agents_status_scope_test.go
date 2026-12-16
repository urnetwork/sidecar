//go:build !ios_extension && !sidecar_http && !js

// Native Harness activity belongs to the Sidecar which owns its run.
package sidecar

import (
	"context"
	"testing"
	"time"
)

// Two owners in one process can register the same name. Activity in one must
// never be enqueued by the other owner's registered writer.
func TestNativeHarnessStatusStaysWithItsSidecar(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	const name = "migration"
	type owner struct {
		core   *Sidecar
		world  *testAgentCardsWorld
		reader *AgentsClient
		writer *AgentStatusWriter
		writes chan error
	}
	newOwner := func() *owner {
		t.Helper()
		world := newTestAgentCardsWorld(t)
		world.member, world.laptop, world.phone = NewId(), NewId(), NewId()
		world.members[world.laptop], world.members[world.phone] = world.member, world.member
		world.consented[world.laptop], world.consented[world.phone] = true, true
		world.timers = newHarnessTestClock()
		client := world.client(world.laptop)
		if _, err := client.Register(ctx, &AgentRegisterArgs{Name: name, Harness: "ur"}); err != nil {
			t.Fatal(err)
		}
		core := testComputeSidecar()
		core.settings.Clock, core.settings.Skill = world.clientClock(), world.settings
		writes := make(chan error, 16)
		core.compute.Store(newSidecarComputeComponents(core, []*sidecarComputeRegistration{
			newSidecarComputeRegistration(agentsComponentName, func(*Sidecar) (*AgentsClient, error) {
				return client, nil
			}, nil),
			newSidecarComputeRegistration(agentsStatusComponentName, func(core *Sidecar) (*AgentStatusWriter, error) {
				writer, err := newSidecarAgentStatus(core)
				if err == nil {
					writer.written = func(_ AgentName, err error) { writes <- err }
				}
				return writer, err
			}, (*AgentStatusWriter).Close),
			testHarnessModelsRegistration(t, world.laptop, world.member),
		}))
		t.Cleanup(core.closeComputeComponents)
		writer, err := core.AgentStatus()
		if err != nil {
			t.Fatal(err)
		}
		return &owner{core: core, world: world, reader: world.client(world.phone), writer: writer, writes: writes}
	}
	first, second := newOwner(), newOwner()
	start := func(owner *owner) (HarnessAgent, chan struct{}) {
		t.Helper()
		router := newHarnessScriptedRouter(t)
		reply := harnessTextCall("The private fixture is ready.")
		reply.release = make(chan struct{})
		router.script(reply)
		world := newHarnessTestWorld(t, router, nil, &HarnessArgs{
			Network:   &harnessSidecarNetwork{sidecar: owner.core},
			TurnHooks: map[string]HarnessTurnHook{agentsTurnHookName: agentsHarnessTurnHook},
		})
		agent := world.agent(t, &HarnessAgentSpec{Name: name})
		if err := agent.Prompt(ctx, "Read the synthetic inventory.", nil); err != nil {
			t.Fatal(err)
		}
		select {
		case <-router.called:
		case <-ctx.Done():
			t.Fatalf("wait for the held native turn: %v", ctx.Err())
		}
		return agent, reply.release
	}
	checkPublished := func(owner *owner, agent HarnessAgent, state AgentState) {
		t.Helper()
		select {
		case err := <-owner.writes:
			if err != nil {
				t.Fatalf("publish the owner's %s status: %v", state, err)
			}
		case <-ctx.Done():
			t.Fatalf("wait for the owner's %s status: %v", state, ctx.Err())
		}
		status, err := owner.reader.Status(ctx, name)
		if err != nil || status == nil || status.Status == nil || status.State != state ||
			status.Status.RunId != agent.Run().Id() || status.WriterSidecarId != owner.world.laptop {
			t.Fatalf("the owner's %s status did not name its own signer and run: %v", state, err)
		}
	}

	firstAgent, completeFirst := start(first)
	if _, _, exists := second.writer.line(name); exists {
		t.Fatal("the second owner's writer enqueued the first owner's same-name run")
	}
	checkPublished(first, firstAgent, AgentStateWorking)
	close(completeFirst)
	if err := firstAgent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	first.world.timers.Advance(first.world.settings.StatusMinInterval)
	first.writer.signal()
	checkPublished(first, firstAgent, AgentStateIdle)
	if _, _, exists := second.writer.line(name); exists {
		t.Fatal("the second owner's writer enqueued the first owner's settlement")
	}

	secondAgent, completeSecond := start(second)
	checkPublished(second, secondAgent, AgentStateWorking)
	// The first owner's writer may still hold its own run's last idle, noted after its idle was published and waiting
	// out the minimum interval. What it noted last and what it holds must both be its own run's.
	firstLatest, firstPending := func() (*AgentStatus, *AgentStatus) {
		first.writer.stateLock.Lock()
		defer first.writer.stateLock.Unlock()
		line := first.writer.lines[name]
		if line == nil {
			return nil, nil
		}
		return line.latest, line.pending
	}()
	for _, status := range []*AgentStatus{firstLatest, firstPending} {
		if status != nil && status.RunId != firstAgent.Run().Id() {
			t.Fatalf("the first owner's writer enqueued the second owner's same-name run %v", status.RunId)
		}
	}
	close(completeSecond)
	if err := secondAgent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
}
