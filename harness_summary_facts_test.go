//go:build !ios_extension && !sidecar_http && !js

package sidecar

// What a mechanical summary lists of a run (harness_summary_facts.go).

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// One call of a run and what became of it.
type testSummaryCall struct {
	name    string
	args    string
	written string
	failed  bool
}

// A mechanical summary lists what a run's calls completed, newest last and each once, with the person's last request and
// no secret in it. A run reopened from its record lists the same.
func TestHarnessSummaryFactsOfCompletedCalls(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	command, start, end := expandRedactTestText(t, "deploy «ghp_{alnum:36}»", 3)
	secret := command[start:end]
	shell, err := json.Marshal(map[string]string{"command": command})
	if err != nil {
		t.Fatal(err)
	}
	calls := []testSummaryCall{
		{name: "read", args: `{"path":"notes.md"}`},
		{name: "write", args: `{"path":"a.md","content":"x"}`, written: "a.md"},
		{name: "edit", args: `{"path":"b.md","edits":[]}`, written: "b.md"},
		{name: "write", args: `{"path":"refused.md","content":"x"}`, failed: true},
		{name: "apply_patch", args: `{"input":"*** Begin Patch\n*** Update File: a.md\n@@\n-x\n+y\n*** End Patch"}`, written: "a.md"},
		{name: harnessToolBash, args: `{"command":"ls"}`},
		{name: harnessToolBash, args: string(shell)},
	}
	nodes := []*HarnessJournalNode{}
	for i, held := range calls {
		call := &HarnessPiToolCall{Id: fmt.Sprintf("call-%d", i), Name: held.name, Arguments: json.RawMessage(held.args)}
		result := &harnessCallResult{toolCall: call, isError: held.failed, writtenPath: held.written}
		if !held.failed {
			result.executed = call
		}
		agent.recordOutcome(result)
		asked := &HarnessPiMessage{}
		if err := json.Unmarshal(fmt.Appendf(nil, `{"role":"assistant","content":[{"type":"toolCall","id":%q,"name":%q,"arguments":%s}]}`, call.Id, held.name, held.args), asked); err != nil {
			t.Fatal(err)
		}
		for _, message := range []*HarnessPiMessage{asked, NewHarnessPiToolResultMessage(call.Id, held.name, nil, nil, held.failed, 0)} {
			nodes = append(nodes, &HarnessJournalNode{RunId: agent.run.Id(), Entry: NewHarnessPiMessageEntry(fmt.Sprintf("node-%d", len(nodes)), "", world.clock.Now(), message)})
		}
	}
	agent.stateLock.Lock()
	agent.personMessages = append(agent.personMessages, harnessPersonMessage{id: "1", text: "Write the notes."}, harnessPersonMessage{id: "2", text: "Now deploy them."})
	agent.stateLock.Unlock()
	check := func(when string) {
		t.Helper()
		facts := agent.SummaryFacts()
		if facts == nil || !slices.Equal(facts.FilesTouched, []string{"b.md", "a.md"}) || len(facts.CommandsRun) != 2 || facts.CommandsRun[0] != "ls" ||
			!strings.HasPrefix(facts.CommandsRun[1], "deploy ") || strings.Contains(facts.CommandsRun[1], secret) || facts.LastUserRequest != "Now deploy them." {
			t.Fatalf("%s the facts are %+v", when, facts)
		}
	}
	check("as the calls came")
	agent.summaryFacts = harnessSummaryFacts{count: agent.summaryFacts.count}
	agent.summaryFacts.restore(nodes, agent.run.Id())
	check("from the record")

	agent.summaryFacts = harnessSummaryFacts{count: 1}
	agent.summaryFacts.restore(nodes, agent.run.Id())
	if facts := agent.SummaryFacts(); !slices.Equal(facts.FilesTouched, []string{"a.md"}) || len(facts.CommandsRun) != 1 {
		t.Fatalf("one of each kept: %+v", facts)
	}
}
