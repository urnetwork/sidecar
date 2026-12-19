//go:build !ios_extension && !sidecar_http && !js

// Three independent reads and a dependent chain through the native loop.
package sidecar

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// A new path from a result and a preexisting one have different provenance.
func TestHarnessBatchReminderInputs(t *testing.T) {
	pair := func(id, path, result string) []*HarnessPiMessage {
		args, err := json.Marshal(map[string]string{"path": path})
		if err != nil {
			t.Fatal(err)
		}
		block := NewHarnessPiToolCallBlock(&HarnessPiToolCall{Id: id, Name: "read", Arguments: args})
		read := NewHarnessPiToolResultMessage(id, "read", []*HarnessPiBlock{NewHarnessPiTextBlock(result)}, nil, false, 0)
		read.readResult = true
		return []*HarnessPiMessage{NewHarnessPiAssistantMessage(&HarnessPiAssistant{Content: []*HarnessPiBlock{block}}), read}
	}
	messages := pair("1", "a.txt", "Look in dir/b.txt")
	messages = append(messages, pair("2", "dir/b.txt", "blue")...)
	messages = append(messages, pair("3", "c.txt", "green")...)
	if harnessIndependentReads(messages) {
		t.Fatal("a newly learned path was independent")
	}
	messages = append([]*HarnessPiMessage{NewHarnessPiUserMessage("read a.txt, dir/b.txt and c.txt", nil, 0)}, messages...)
	if !harnessIndependentReads(messages) {
		t.Fatal("a path in the prompt was treated as a dependency")
	}
	messages[4].readResult = false
	if harnessIndependentReads(messages) {
		t.Fatal("a write counted as a read")
	}
}

// The same three turns are taught only at strong strength, only when the
// signed control permits it, and only after the third result.
func TestHarnessBatchReminderNative(t *testing.T) {
	for _, trial := range []struct{ weak, disabled bool }{{}, {weak: true}, {disabled: true}} {
		tool := harnessLoopTool("inspect", "", HarnessToolTierRead, func(context.Context, []byte) (*HarnessToolResult, error) {
			return &HarnessToolResult{Text: "checked", Trust: HarnessToolTrusted}, nil
		})
		world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{"inspect": tool}, nil)
		agent := world.agent(t, nil).(*harnessAgent)
		if trial.weak {
			agent.strength = HarnessStrengthWeak
		}
		if trial.disabled {
			agent.controls.BatchReminders = HarnessSwitchOff
		}
		log := harnessCollect(t, agent)
		// Read separate files. Repeating one call belongs to the loop guard.
		world.router.script(harnessToolsCall([3]string{"1", "inspect", `{"file":"alpha.txt"}`}),
			harnessToolsCall([3]string{"2", "inspect", `{"file":"beta.txt"}`}),
			harnessToolsCall([3]string{"3", "inspect", `{"file":"gamma.txt"}`}), harnessTextCall("done"))
		if err := agent.Prompt(t.Context(), "Read three files", nil); err != nil {
			t.Fatal(err)
		}
		count, reads := 0, 0
		for _, event := range log.until(t, HarnessEventAgentSettled) {
			if event.Type == HarnessEventToolExecutionEnd {
				reads++
			}
			if event.Type == HarnessEventMessageEnd && event.Message() != nil && event.Message().Text() == harnessBatchReminder {
				if reads != 3 {
					t.Fatalf("reminded after %d reads", reads)
				}
				count++
			}
		}
		want := 1
		if trial.weak || trial.disabled {
			want = 0
		}
		if reads != 3 || count != want {
			t.Fatalf("trial %+v reads %d reminders %d", trial, reads, count)
		}
	}
	if !strings.Contains(harnessStrongLimits, harnessBatchReminder) || strings.Contains(harnessWeakPrompt, harnessBatchReminder) {
		t.Fatal("the prompt paragraph did not follow strength")
	}
}
