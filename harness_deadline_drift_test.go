//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The turns that never count toward the first pass.
package sidecar

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"
)

// DUE-7. A check that passed says nothing new until a file changes, and lint
// counts only where the first pass asks for it. A test-fix cycle on the first
// pass's own failing test never counts as drift.
func TestHarnessDeadlineDriftChecksRunAgain(t *testing.T) {
	type turn struct {
		tool, arguments string
		failed          bool
	}
	test := func(failed bool) turn {
		return turn{tool: "bash", arguments: `{"command":"go test ./login"}`, failed: failed}
	}
	fix := turn{tool: "edit", arguments: `{"path":"login.go"}`}
	lint := turn{tool: "bash", arguments: `{"command":"golangci-lint run"}`}
	for _, item := range []struct {
		name  string
		done  string
		turns []turn
		drift int
	}{
		{name: "passed again", turns: []turn{test(false), test(false), test(false), test(false)}, drift: 3},
		{name: "test and fix", turns: []turn{test(true), fix, test(true), fix, test(false)}},
		{name: "still failing", turns: []turn{test(true), test(true), test(true)}},
		{name: "changed since", turns: []turn{test(false), fix, test(false), fix, test(false)}},
		{name: "lint nobody asked for", turns: []turn{lint, lint, lint}, drift: 3},
		{name: "lint done names", done: "The login tests and lint pass", turns: []turn{lint, fix, lint}},
		{name: "a file no step names", turns: []turn{{tool: "edit", arguments: `{"path":"docs/style.md"}`}, {tool: "write", arguments: `{"path":"docs/a.md"}`}}, drift: 2},
	} {
		world, value := newHarnessWorkEventWorld(t, nil)
		agent := value.(*harnessAgent)
		agent.startDeadline(&harnessInput{requested: world.clock.Now(), text: "in 40 minutes", origin: HarnessPersonOrigin()})
		agent.deadline.lock.Lock()
		agent.deadline.scope = &agentWorkIntent{Done: item.done, FirstPass: []string{"fix", "check"}}
		agent.deadline.lock.Unlock()
		work := &agent.run.work
		work.stateLock.Lock()
		work.current = &agentWorkGoal{goal: "login", steps: []agentWorkStepState{
			{step: AgentWorkStep{Id: "fix", Title: "Fix the login", Estimate: 3, State: AgentWorkDoing, Makes: []string{"login.go"}}},
			{step: AgentWorkStep{Id: "check", Title: "Run the login tests", Estimate: 2, State: AgentWorkTodo}},
		}}
		work.stateLock.Unlock()
		for i, turn := range item.turns {
			id := fmt.Sprintf("call-%d", i)
			message := NewHarnessPiAssistantMessage(&HarnessPiAssistant{StopReason: HarnessPiStopToolUse, Usage: &HarnessPiUsage{},
				Content: []*HarnessPiBlock{NewHarnessPiToolCallBlock(&HarnessPiToolCall{Id: id, Name: turn.tool, Arguments: json.RawMessage(turn.arguments)})}})
			details := json.RawMessage(`{"exit_code":0}`)
			if turn.failed {
				details = json.RawMessage(`{"exit_code":1}`)
			}
			result := NewHarnessPiToolResultMessage(id, turn.tool, []*HarnessPiBlock{NewHarnessPiTextBlock("output")}, details, false, 1)
			agent.observeDeadlineDrift(message, []*HarnessPiMessage{result})
		}
		agent.deadline.lock.Lock()
		drift := agent.deadline.drift
		agent.deadline.lock.Unlock()
		if drift != item.drift {
			t.Errorf("%s: %d turns outside the first pass, not %d", item.name, drift, item.drift)
		}
	}
}

// HIMP-11. A step that names its files in its own words has them in the first pass, though it lists none as made: the
// repair of a file it names is no drift, and neither is a command over one. Another file still is.
func TestHarnessDeadlineDriftFilesAStepNames(t *testing.T) {
	const title = "Make `vendors.csv` from `docs/vendors.md`: columns name, plan, price, in that order."
	if names := harnessNamedFiles(title + " See ../notes.md or v2 and stop."); !slices.Equal(names, []string{"vendors.csv", "docs/vendors.md"}) {
		t.Errorf("the step names %q", names)
	}
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	agent.startDeadline(&harnessInput{requested: world.clock.Now(), text: "in 40 minutes", origin: HarnessPersonOrigin()})
	agent.deadline.lock.Lock()
	agent.deadline.scope = &agentWorkIntent{Done: "It is written.", FirstPass: []string{"work"}}
	agent.deadline.lock.Unlock()
	work := &agent.run.work
	work.stateLock.Lock()
	work.current = &agentWorkGoal{goal: "vendors", steps: []agentWorkStepState{{step: AgentWorkStep{Id: "work", Title: title, State: AgentWorkDoing}}}}
	work.stateLock.Unlock()
	for index, turn := range []struct {
		tool, arguments string
		drift           int
	}{
		{tool: "read", arguments: `{"path":"docs/vendors.md"}`},
		{tool: "write", arguments: `{"path":"vendors.csv"}`},
		{tool: "write", arguments: `{"path":"notes.txt"}`, drift: 1},
		{tool: "read", arguments: `{"path":"vendors.md"}`, drift: 2},
		{tool: "bash", arguments: `{"command":"head -1 vendors.csv"}`},
		{tool: "bash", arguments: `{"command":"ls"}`, drift: 1},
	} {
		message := NewHarnessPiAssistantMessage(&HarnessPiAssistant{StopReason: HarnessPiStopToolUse, Usage: &HarnessPiUsage{},
			Content: []*HarnessPiBlock{NewHarnessPiToolCallBlock(&HarnessPiToolCall{Id: "call", Name: turn.tool, Arguments: json.RawMessage(turn.arguments)})}})
		agent.observeDeadlineDrift(message, []*HarnessPiMessage{
			NewHarnessPiToolResultMessage("call", turn.tool, []*HarnessPiBlock{NewHarnessPiTextBlock("output")}, json.RawMessage(`{"exit_code":0}`), false, 1)})
		agent.deadline.lock.Lock()
		drift := agent.deadline.drift
		agent.deadline.lock.Unlock()
		if drift != turn.drift {
			t.Errorf("turn %d, %s %s: %d turns outside the first pass, not %d", index+1, turn.tool, turn.arguments, drift, turn.drift)
		}
	}
}
