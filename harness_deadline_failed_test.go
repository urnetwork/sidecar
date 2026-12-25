//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// A first-pass step whose own check fails is still to make, whatever the agent called it.
package sidecar

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// DUE-6 and DUE-10. The agent calls a step done whose file doesn't parse. The step is in hand still: its minutes are in
// what is left, later work waits for it by name, no plan drops it and no grace is given, until the file parses. A step
// that made nothing the Harness can read is no failed one.
func TestHarnessDeadlineKeepsAStepWhoseCheckFails(t *testing.T) {
	const plan = `{"goal":"Prepare the report","done":"Every part parses","first_pass":["a","b"],"estimate":10,"deadline":"60 minutes","later":[{"text":"Index","kind":"offer","why":"navigation"}],"steps":[{"id":"a","title":"Totals","state":"doing","makes":["a.json"],"estimate":7},{"id":"b","title":"Charts","state":"todo","after":["a"],"makes":["b.json"],"estimate":3},{"id":"index","title":"Index","state":"todo","pass":"later","makes":["index.json"],"estimate":1}]}`
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{
		"write": harnessToolSpecs["write"], AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan],
	}, nil)
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	agent := world.agent(t, nil).(*harnessAgent)
	world.router.script(harnessToolsCall([3]string{"plan", AgentToolWorkPlan, plan}), harnessTextCall("The plan stands."))
	harnessPromptIdle(t, agent, "Prepare the report in 60 minutes")
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	work := &agent.run.work
	// a report that calls the step done, and the check at the end of its turn
	done := func(id, content string) {
		t.Helper()
		if content != "" {
			if _, err := agent.workspace.WriteFile(id+".json", []byte(content)); err != nil {
				t.Fatal(err)
			}
			agent.amplifier.files[id+".json"] = true
		}
		work.stateLock.Lock()
		for i := range work.current.steps {
			if work.current.steps[i].step.Id == id {
				work.current.steps[i].step.State = AgentWorkDone
			}
		}
		work.stateLock.Unlock()
		agent.acceptDeadlinePlan(world.clock.Now())
		current, _ := work.deadlinePlan()
		agent.checkStepOutputs(current.Steps)
	}
	// the same plan without the step
	without := func(id string) error {
		t.Helper()
		current, _ := work.deadlinePlan()
		next := &agentWorkGoal{goal: current.Goal}
		for _, step := range current.Steps {
			if step.Id != id {
				step.After = slices.DeleteFunc(slices.Clone(step.After), func(need string) bool { return need == id })
				next.steps = append(next.steps, agentWorkStepState{step: step})
			}
		}
		return agent.checkDeadlinePlan(&agentWorkRun{current: next})
	}
	for _, each := range []struct {
		what, id, content string
		meter             string
		open              []string
		// What a later step is told, and whether the plan may leave the step out.
		later   string
		dropped bool
		grace   bool
	}{
		{what: "called done with a file that doesn't parse", id: "a", content: `{"totals":`,
			meter: "0 of 60 min · first pass 0 of 2 · about 10 min for it", open: []string{"a", "b"}, later: "steps a and b are open"},
		{what: "mended", id: "a", content: `{"totals":[]}`,
			meter: "0 of 60 min · first pass 1 of 2 · about 3 min for it", open: []string{"b"}, later: "step b is open", dropped: true, grace: true},
		{what: "called done with no file of the agent's", id: "b",
			meter: "0 of 60 min · first pass 1 of 2", later: "the checks are open", dropped: true},
	} {
		done(each.id, each.content)
		now := world.clock.Now()
		reading := agent.deadlineSnapshot(now)
		if meter := agent.deadlineMeter(now).text(); meter != each.meter {
			t.Errorf("a step %s: the meter reads %q, not %q", each.what, meter, each.meter)
		}
		var open []string
		for _, step := range agent.remainingPass().Steps {
			open = append(open, step.Id)
		}
		if !slices.Equal(open, each.open) {
			t.Errorf("a step %s: open are %v, not %v", each.what, open, each.open)
		}
		if err := agent.canStartStep(AgentWorkStep{Id: "index", Pass: AgentWorkLater, Estimate: 1}, reading, now); err == nil || !strings.Contains(err.Error(), each.later) {
			t.Errorf("a step %s: later work was told %v, not %q", each.what, err, each.later)
		}
		if err := without(each.id); (err == nil) != each.dropped {
			t.Errorf("a step %s: a plan without it was answered %v", each.what, err)
		}
		if grace := agent.deadlineGrace(reading); !grace.IsZero() != each.grace {
			t.Errorf("a step %s: its grace ends at %v", each.what, grace)
		}
	}
}
