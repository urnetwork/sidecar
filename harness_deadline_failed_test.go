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
// what is left, later work waits for it by name, no plan drops it and no grace is given, until the file parses. So is one
// whose file a strong harness refused to write for that, until a file is there. A step that made nothing the Harness can
// read is no failed one.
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
	done := func(id, content, refused, command string) {
		t.Helper()
		if refused != "" {
			agent.recordOutcome(&harnessCallResult{isError: true, unparsedPath: refused})
		}
		if command != "" {
			if _, err := agent.workspace.WriteFile(id+".json", []byte(command)); err != nil {
				t.Fatal(err)
			}
		}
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
		// A file whose write was refused, and what a command wrote to the step's own.
		refused, command string
		meter            string
		open             []string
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
		{what: "called done though its write was refused", id: "b", refused: "b.json",
			meter: "0 of 60 min · first pass 1 of 2 · about 3 min for it", open: []string{"b"}, later: "step b is open"},
		{what: "made by a command after that", id: "b", command: `{"charts":[]}`,
			meter: "0 of 60 min · first pass 1 of 2", later: "the checks are open", dropped: true},
	} {
		done(each.id, each.content, each.refused, each.command)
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

// DUE-6. A strong harness refuses a write that doesn't parse, so the file of the step the agent then calls done isn't
// there at all. Its minutes are in the clock the agent reads next, and leave it once the file is written.
func TestHarnessDeadlineKeepsAStepWhoseWriteWasRefused(t *testing.T) {
	plan := func(a, b string) string {
		return `{"goal":"Work out the figures","done":"Every part parses","first_pass":["a","b"],"estimate":10,"deadline":"60 minutes","steps":[{"id":"a","title":"Totals","state":"` + a +
			`","makes":["a.json"],"estimate":7},{"id":"b","title":"Charts","state":"` + b + `","after":["a"],"makes":["b.json"],"estimate":3}]}`
	}
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{
		"write": harnessToolSpecs["write"], AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan],
	}, nil)
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	agent := world.agent(t, nil).(*harnessAgent)
	world.router.script(
		harnessToolsCall([3]string{"plan", AgentToolWorkPlan, plan("doing", "todo")}),
		harnessToolsCall([3]string{"broken", "write", `{"path":"./a.json","content":"{\"totals\":"}`}),
		harnessToolsCall([3]string{"claim", AgentToolWorkPlan, plan("done", "doing")}),
		harnessToolsCall([3]string{"mended", "write", `{"path":"a.json","content":"{\"totals\":[]}"}`}),
		harnessToolsCall([3]string{"charts", "write", `{"path":"b.json","content":"{\"charts\":[]}"}`}),
		harnessTextCall("Both are written."),
	)
	harnessPromptIdle(t, agent, "Work out the figures in 60 minutes")
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	calls := world.router.made()
	if len(calls) != 6 {
		t.Fatalf("the run made %d model calls, not 6", len(calls))
	}
	// a result's line carries the clock from before its own turn is checked
	for i, each := range []struct{ id, says, meter string }{
		{id: "broken", says: "unexpected end of JSON input", meter: "first pass 0 of 2 · about 10 min for it"},
		{id: "claim", says: "Work plan updated.", meter: "first pass 0 of 2 · about 10 min for it"},
		{id: "mended", says: "Successfully wrote to a.json", meter: "first pass 0 of 2 · about 10 min for it"},
		{id: "charts", says: "Successfully wrote to b.json", meter: "first pass 1 of 2 · about 3 min for it"},
	} {
		if read := testHarnessAskToolText(t, calls[i+2], each.id); !strings.Contains(read, each.says) || !strings.Contains(read, "0 of 60 min · "+each.meter) {
			t.Errorf("after %q the agent read %q, not %q with the clock %q", each.id, read, each.says, each.meter)
		}
	}
}
