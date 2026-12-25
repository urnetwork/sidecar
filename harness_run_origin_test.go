//go:build !ios_extension && !sidecar_http && !js

// The native Harness publishes a versioned card. The card alone cannot establish the origin of a reopened run.

package sidecar

import (
	"slices"
	"testing"
)

// Read the card on another device, then replay the scripted conversation with an older run file.
// Compare support decisions on the two stores without sending anything.
func TestHarnessRunCardAndLegacySupportApproval(t *testing.T) {
	ctx := t.Context()
	cards := newTestAgentCardsWorld(t)
	laptop, phone := cards.client(cards.laptop), cards.client(cards.phone)
	router := newHarnessScriptedRouter(t)
	journal := newHarnessTestJournal(t)
	openRuns := newHarnessTestOpenRuns()
	clock := newHarnessTestClock()
	start := func(runs *RunStore) *Harness {
		t.Helper()
		skill := NewAgentsHarnessSkill(&AgentsHarnessSkillArgs{
			Client:  func() (*AgentsClient, error) { return laptop, nil },
			Harness: agentsHarnessName("1.0"),
		})
		harness, err := NewHarness(&HarnessArgs{
			Router: router, Journal: journal, Skill: skill, Runs: runs, Clock: clock,
			OpenRuns: openRuns, RunReader: &harnessTestRunReader{journal: journal},
			Tools: map[string]*HarnessToolSpec{}, TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(),
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(harness.Close)
		return harness
	}
	// notes are what the agent hears after the prompt
	ask := func(agent HarnessAgent, prompt, answer string, notes ...string) *InferRequest {
		t.Helper()
		before := len(router.made())
		call := harnessTextCall(answer)
		for _, event := range call.events {
			if event.Usage != nil {
				event.Usage.ChargeNanoUsd = 0
			}
		}
		router.script(call)
		log := harnessCollect(t, agent)
		if err := agent.Prompt(ctx, prompt, nil); err != nil {
			t.Fatal(err)
		}
		events := log.until(t, HarnessEventAgentSettled)
		if err := agent.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		if harnessStopReason(events[len(events)-1]) != HarnessStopEnded || !slices.ContainsFunc(events, func(event *HarnessEvent) bool {
			if event.Type != HarnessEventMessageEnd {
				return false
			}
			message := event.Message()
			return message != nil && message.Role() == HarnessPiRoleAssistant && message.Text() == answer
		}) {
			t.Fatalf("the scripted turn for %q ended without its answer", prompt)
		}
		made := router.made()
		if len(made) != before+1 {
			t.Fatalf("scripted calls for %q = %d", prompt, len(made)-before)
		}
		request := made[before]
		last := []string{}
		for _, message := range request.Messages[max(0, len(request.Messages)-1-len(notes)):] {
			last = append(last, message.Text())
		}
		if request.RunId == nil || *request.RunId != agent.Run().Id() || request.AgentId == nil || *request.AgentId != agent.Id() ||
			request.Model != harnessTestModel || request.Budget != nil || !slices.Equal(last, append([]string{prompt}, notes...)) {
			t.Fatalf("wrong scripted request for %q, which ends in %q", prompt, last)
		}
		return request
	}

	native := newTestSafetyAutoEnv(t, DefaultSafetySettings())
	agent, err := start(native.runs).NewAgent(ctx, &HarnessAgentSpec{Name: "keeper", Model: harnessTestModel})
	if err != nil {
		t.Fatal(err)
	}
	ask(agent, "Remember the draft.", "The draft is ready.")
	view, err := phone.Card(ctx, "keeper")
	if err != nil || view.Card.Harness != "ur 1.0" || view.Card.Model != harnessTestModel || view.Card.SidecarId != cards.laptop {
		t.Fatalf("registered card %v, %v", view, err)
	}
	runId := agent.Run().Id()
	file, err := native.runs.Get(runId)
	if err != nil || file.Harness != "ur" || !file.NativeHarness || file.ProcessId != 0 {
		t.Fatalf("new run %v, %v", file, err)
	}

	// The saved conversation and open-run registry identify the same agent. Only the older store lacks native provenance.
	legacy := newTestSafetyAutoEnv(t, DefaultSafetySettings())
	if err := legacy.runs.Create(ctx, &RunFile{RunId: runId, Harness: "ur-harness"}); err != nil {
		t.Fatal(err)
	}
	reopened, err := start(legacy.runs).Reopen(ctx)
	if err != nil || len(reopened) != 1 {
		t.Fatalf("reopened %d agents, %v", len(reopened), err)
	}
	again := reopened[0]
	if again.Id() != agent.Id() || again.Run().Id() != runId || again.Name() != agent.Name() {
		t.Fatal("reopen lost the agent or run identity")
	}
	// its app starts with an empty folder for workspaces
	request := ask(again, "What did you remember?", "The draft.", harnessWorkspaceGoneNote)
	if !slices.ContainsFunc(request.Messages, func(message *InferMessage) bool {
		return message.Role == InferRoleAssistant && message.Text() == "The draft is ready."
	}) {
		t.Fatal("the reopened model request lost the scripted reply")
	}

	// Exercise the same support gate with fully covered, benign taint inputs on each run.
	decide := func(env *testSafetyAutoEnv, run *HarnessRun) *SafetyVerdict {
		t.Helper()
		env.read(t, run.Id(), &SafetyInputItem{Pointer: "/text", Text: "ab ab"})
		if inputs := env.settled(t, run.Id()); len(inputs.Unknown) != 0 || len(inputs.Inputs) != 1 || inputs.Inputs[0].Score == nil {
			t.Fatalf("incomplete scoring inputs for the run, unknown %v", inputs.Unknown)
		}
		args := env.args
		args.Kind = SidecarActionSupportSend
		args.Action.Kind = uint32(args.Kind)
		args.Action.Host, args.Action.Url = "", ""
		args.RunId, args.MemberId = run.Id(), cards.member
		args.Payload, args.Destination = "export fails with ab", nil
		args.Tainted = run.Tainted()
		return SafetyAutoOk(ctx, args, env.sources)
	}
	allowed := decide(native, agent.Run())
	if !allowed.AutoMode || allowed.Verdict != SafetyVerdictAllow || allowed.Reason != SafetyReasonClean || allowed.RunCount != 1 {
		t.Fatalf("native support decision %+v", allowed)
	}
	asked := decide(legacy, again.Run())
	if !asked.AutoMode || asked.Verdict != SafetyVerdictAsk || asked.Reason != SafetyReasonInputsUnknown ||
		!slices.Equal(asked.Rules, []SafetyRule{SafetyRuleInputsUnknown}) {
		t.Fatalf("legacy support decision %+v", asked)
	}
	old, err := legacy.runs.Get(runId)
	if err != nil || old.Harness != "ur-harness" || old.NativeHarness || old.ProcessId != 0 || !old.AutoFlagged ||
		old.AutoApprovalCount != 0 || !slices.Contains(old.Gaps, RecordCoverageGapDowntime) {
		t.Fatalf("legacy run after the decision %v, %v", old, err)
	}
}
