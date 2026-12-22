//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The turns that never count toward the first pass.
package sidecar

import (
	"encoding/json"
	"fmt"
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
