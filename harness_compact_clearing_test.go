//go:build !ios_extension && !sidecar_http && !js

// The batched clearing of older tool results (DESIGN-COMPUTE §50.4 rule 5; CACHE-3).
package sidecar

import (
	"fmt"
	"strings"
	"testing"
)

// Older results are cleared together once that frees a quarter of the working budget, over as many prompts as they came
// in, and the newest five stay whole.
func TestHarnessClearingWaitsUntilItFreesAQuarter(t *testing.T) {
	const budget = 8000
	world := newHarnessContextEditWorld(t)
	script := newHarnessToolsLoadScript(world)
	agent := world.agent(t, harnessStrengthTestWeakModel)
	read := func(name string, tokens int) [3]string {
		t.Helper()
		text := strings.Repeat(name+" holds blue and green boxes.\n", tokens)
		if _, err := agent.workspace.WriteFile(name, []byte(text[:tokens*agent.harness.settings.TokenEstimateByteCount])); err != nil {
			t.Fatal(err)
		}
		return [3]string{name, "read", fmt.Sprintf(`{"path":%q}`, name)}
	}
	newest := func(prefix string) [][3]string {
		calls := [][3]string{}
		for i := range agent.harness.settings.ClearingKeepCount {
			calls = append(calls, read(fmt.Sprintf("%s-%d", prefix, i), 40))
		}
		return calls
	}
	script.push([][3]string{read("first", budget*11/100)}, newest("early"), "Read.")
	world.prompt(t, agent, "Read the first source.")
	if saved, clear := agent.planOlderResults(budget); saved != 0 || clear != nil {
		t.Fatalf("a clearing of a tenth of the budget would run and free %d tokens", saved)
	}

	script.push([][3]string{read("second", budget*15/200)}, [][3]string{read("third", budget*15/200)}, newest("late"), "Read.")
	world.prompt(t, agent, "Now read the other two.")
	saved, clear := agent.planOlderResults(budget)
	if clear == nil || saved < budget/4 {
		t.Fatalf("a clearing of a quarter of the budget would not run: it frees %d tokens", saved)
	}
	before := agent.contextTokens()
	if err := clear(t.Context()); err != nil {
		t.Fatal(err)
	}
	if after := agent.contextTokens(); before-after < budget/4 {
		t.Fatalf("the clearing took the context from %d to %d tokens", before, after)
	}
	if saved, clear := agent.planOlderResults(budget); saved != 0 || clear != nil {
		t.Fatalf("a second clearing would run at once and free %d tokens", saved)
	}

	script.push("Done.")
	world.prompt(t, agent, "Is that all?")
	calls := world.check.direct.called()
	last := calls[len(calls)-1].Request
	for _, name := range []string{"first", "second", "third"} {
		if answer := harnessContextEditAnswer(last, name); answer == nil || !strings.Contains(answer.Text(), "Use result_read with id") {
			t.Fatalf("the next request still holds %s whole", name)
		}
	}
	for i := range agent.harness.settings.ClearingKeepCount {
		name := fmt.Sprintf("late-%d", i)
		if answer := harnessContextEditAnswer(last, name); answer == nil || !strings.Contains(answer.Text(), name+" holds blue") {
			t.Fatalf("the clearing took %s, one of the newest results", name)
		}
	}
}
