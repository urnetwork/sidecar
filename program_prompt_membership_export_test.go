//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"testing"
	"time"
)

// Keep the ordinary scripted skill. Its generated run must also exist in the test record's separate fake run view.
type programPromptFixtureSkill struct {
	HarnessSkill
	start func(Id)
}

func (self *programPromptFixtureSkill) Register(ctx context.Context, registration *HarnessAgentRegistration) (string, error) {
	name, err := self.HarnessSkill.Register(ctx, registration)
	if err == nil {
		self.start(registration.RunId)
	}
	return name, err
}

// Exercise the existing two daemon handlers with a synthetic caller, a scripted router and the real session journal.
// The callback inspects the signed prefix before the caller submits any text. No Program is injected into the run.
func ProgramPromptFixtureForTest(t *testing.T, sessions *SessionJournal, start func(Id), before func(Id, Id),
	inputs []string) (Id, Id, string, string) {
	t.Helper()
	world := newHarnessLaunchTestWorld(t, nil, nil)
	world.harness.skill = &programPromptFixtureSkill{HarnessSkill: world.skill, start: start}
	world.harness.journal = newHarnessSessionJournal(func() (harnessSessionStore, error) { return sessions, nil })
	methods := newTestHarnessDaemonMethods(world, nil)
	caller := &testHarnessCaller{pid: 100, confirmed: true}
	agent, opened := testHarnessDaemonAgent(t, world, methods, caller, &HarnessAgentParams{Name: "entry", Model: harnessTestModel})
	defer agent.Close()
	runId, agentId := agent.Run().Id(), agent.Id()
	if !opened.Created || opened.Run != runId.String() || opened.Agent != agentId.String() || len(world.router.made()) != 0 {
		t.Fatal("expected a fresh idle agent before any prompt")
	}
	before(runId, agentId)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	for i, input := range inputs {
		world.router.script(harnessTextCall("Fixture completed."))
		reply := &HarnessPromptReply{}
		params := &HarnessPromptParams{Agent: opened.Agent, Mode: HarnessPromptModePrompt, Text: input}
		if err := caller.call(methods[HarnessDaemonMethodPrompt], params, reply); err != nil ||
			reply.Disposition != HarnessPromptStarted || reply.Untrusted {
			t.Fatalf("scripted prompt %d did not start", i+1)
		}
		if err := agent.WaitForIdle(ctx); err != nil {
			t.Fatalf("scripted prompt %d did not finish", i+1)
		}
		calls := world.router.made()
		if len(calls) != i+1 {
			t.Fatalf("expected one scripted call for prompt %d", i+1)
		}
		call := calls[i]
		if call.RunId == nil || *call.RunId != runId || call.AgentId == nil || *call.AgentId != agentId ||
			call.Model != harnessTestModel || testHarnessLastUserText(call) != input {
			t.Fatalf("live request %d did not match its submitted prompt", i+1)
		}
	}
	return runId, agentId, agent.Name(), harnessTestModel
}
