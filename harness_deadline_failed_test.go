//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// A first-pass step whose own check fails is still to make, whatever the agent called it.
package sidecar

import (
	"encoding/json"
	"maps"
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
		if read := testHarnessAskToolText(t, calls[i+2], each.id); !strings.Contains(read, each.says) {
			t.Errorf("after %q the agent read %q, not %q", each.id, read, each.says)
		}
		if clock := testRefusedClock(t, world, agent, each.id); clock != "0 of 60 min · "+each.meter {
			t.Errorf("after %q the agent read the clock %q, not %q", each.id, clock, each.meter)
		}
	}
}

// The clock in the journaled result of callId, which the session's renderer adds to the result the agent reads. This
// world's own renderer leaves it out.
func testRefusedClock(t *testing.T, world *harnessTestWorld, agent *harnessAgent, callId string) string {
	t.Helper()
	world.journal.stateLock.Lock()
	defer world.journal.stateLock.Unlock()
	for _, node := range world.journal.runNodes[agent.run.Id()] {
		if message := node.Entry.Message(); message != nil && message.Role() == HarnessPiRoleToolResult && message.ToolCallId() == callId {
			if meter := message.TurnMeter(); meter != nil && meter.Clock != nil {
				return meter.Clock.text()
			}
			return ""
		}
	}
	t.Fatalf("no journaled result of %s", callId)
	return ""
}

// Both parts of the figures as the agent reports them, each a step of its own.
func testRefusedPlan(state string) [3]string {
	return [3]string{"plan-" + state, AgentToolWorkPlan, strings.ReplaceAll(`{"goal":"Work out the figures","done":"Every part parses","first_pass":["a","b"],"estimate":2,"deadline":"60 minutes","steps":[`+
		`{"id":"a","title":"Totals","state":"STATE","makes":["a.json"],"estimate":1},{"id":"b","title":"Charts","state":"STATE","makes":["b.json"],"estimate":1}]}`, "STATE", state)}
}

// The files of a delivery's checkpoint, by name.
func testRefusedCheckpoint(t *testing.T, world *harnessTestWorld, agent *harnessAgent, result HarnessPassResult) []string {
	t.Helper()
	node := world.journal.node(agent.run.Id(), result.Checkpoint)
	if node == nil {
		t.Fatalf("no checkpoint %q of %+v", result.Checkpoint, result)
	}
	var held harnessCheckedFiles
	if err := json.Unmarshal(node.Entry.Field("data"), &held); err != nil {
		t.Fatal(err)
	}
	return slices.Sorted(maps.Keys(held.Files))
}

// DUE-6. Every step is called done though a strong harness refused the file of one, and the file that was written parses.
// No first pass is ready without the other: the check at the end of the agent's turn names the open step, also in a
// follow-up of the same request, and the pass is delivered with both files once the refused one is there.
func TestHarnessDeadlineHoldsTheFirstPassForARefusedFile(t *testing.T) {
	const open = "finish the first pass first: step a is open"
	for _, followUp := range []bool{false, true} {
		world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{
			"write": harnessToolSpecs["write"], AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan],
		}, nil)
		t.Cleanup(func() { world.clock.Advance(time.Second) })
		agent := world.agent(t, nil).(*harnessAgent)
		charts := [3]string{"charts", "write", `{"path":"b.json","content":"{\"charts\":[]}"}`}
		script := []*harnessScriptedCall{
			harnessToolsCall(testRefusedPlan("doing")),
			harnessToolsCall([3]string{"broken", "write", `{"path":"a.json","content":"{\"totals\":"}`}, charts),
		}
		release := make(chan struct{})
		if followUp {
			answer := harnessTextCall("The charts are ready.")
			answer.release = release
			charts[0] = "charts-again"
			script = append(script, answer, harnessToolsCall(charts))
		}
		script = append(script,
			harnessToolsCall(testRefusedPlan("done")),
			harnessTextCall("Both are ready."),
			harnessToolsCall([3]string{"mended", "write", `{"path":"a.json","content":"{\"totals\":[]}"}`}),
			harnessTextCall("Now both are ready."),
		)
		world.router.script(script...)
		harnessPromptIdle(t, agent, "Work out the figures in 60 minutes")
		if followUp {
			for range 3 {
				<-world.router.called
			}
			agent.FollowUp("Go on with the totals")
			close(release)
		}
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		calls, results := world.router.made(), agent.delivery.results
		if len(calls) != len(script) {
			t.Fatalf("follow-up %t: the run made %d model calls, not %d, and delivered %+v", followUp, len(calls), len(script), results)
		}
		for i, call := range calls {
			data, err := json.Marshal(call.Messages)
			if err != nil {
				t.Fatal(err)
			}
			// the answer that called both ready is the third from the end, and every later request holds the words
			if told := strings.Contains(string(data), open); told != (len(calls)-2 <= i) {
				t.Errorf("follow-up %t: request %d says %q %t: %s", followUp, i, open, told, data)
			}
		}
		if len(results) != 1 || results[0].Stage != "delivered" || results[0].Checks != "passed" {
			t.Fatalf("follow-up %t: the run delivered %+v", followUp, results)
		}
		if files := testRefusedCheckpoint(t, world, agent, results[0]); !slices.Equal(files, []string{"a.json", "b.json"}) {
			t.Fatalf("follow-up %t: the first pass holds %q", followUp, files)
		}
	}
}

// DUE-10. The deadline comes before the refused file is there. The run stops with no grace, delivers the part that works
// and names the other as missing. It had called the first pass ready without it.
func TestHarnessDeadlineNamesARefusedFilesStepAsMissing(t *testing.T) {
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{
		"write": harnessToolSpecs["write"], AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan],
	}, nil)
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	agent := world.agent(t, nil).(*harnessAgent)
	log, release := harnessCollect(t, agent), make(chan struct{})
	last := harnessTextCall("Both are ready.")
	last.release = release
	world.router.script(
		harnessToolsCall(testRefusedPlan("doing")),
		harnessToolsCall([3]string{"broken", "write", `{"path":"a.json","content":"{\"totals\":"}`}, [3]string{"charts", "write", `{"path":"b.json","content":"{\"charts\":[]}"}`}),
		harnessToolsCall(testRefusedPlan("done")),
		last,
	)
	harnessPromptIdle(t, agent, "Work out the figures in 5 minutes")
	for range 4 {
		<-world.router.called
	}
	// within the grace, which the step's one minute would fit
	world.clock.Advance(5*time.Minute + time.Second)
	close(release)
	events := log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	results, reading := agent.delivery.results, agent.deadlineSnapshot(world.clock.Now())
	if got := harnessStopReason(events[len(events)-1]); got != HarnessStopEnded || len(world.router.made()) != 4 || !reading.Stopped || !reading.GraceEnd.IsZero() {
		t.Fatalf("the run ended as %q after %d calls, its clock %+v", got, len(world.router.made()), reading)
	}
	if len(results) != 1 || results[0].Stage != harnessPassPartial || results[0].Checks != "passed" || !slices.Equal(results[0].Missing, []string{"Totals"}) || !reading.FirstReady.IsZero() {
		t.Fatalf("the run delivered %+v, its clock %+v", results, reading)
	}
	if files := testRefusedCheckpoint(t, world, agent, results[0]); !slices.Equal(files, []string{"b.json"}) {
		t.Fatalf("the partial delivery holds %q", files)
	}
}

// DUE-6. A file refused once and written after that is refused no longer: a command that moves it leaves its step as done
// as any other's.
func TestHarnessDeadlineForgetsARefusalOnceTheFileIsWritten(t *testing.T) {
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{
		"write": harnessToolSpecs["write"], AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan],
	}, nil)
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	agent := world.agent(t, nil).(*harnessAgent)
	world.router.script(harnessToolsCall(testRefusedPlan("doing")), harnessTextCall("The plan stands."))
	harnessPromptIdle(t, agent, "Work out the figures in 60 minutes")
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	work := &agent.run.work
	work.stateLock.Lock()
	for i := range work.current.steps {
		work.current.steps[i].step.State = AgentWorkDone
	}
	work.stateLock.Unlock()
	for _, each := range []struct {
		result *harnessCallResult
		open   []string
	}{
		{result: &harnessCallResult{isError: true, unparsedPath: "a.json"}, open: []string{"a"}},
		{result: &harnessCallResult{writtenPath: "./a.json"}},
	} {
		// no such file is there in either case, as after a move
		agent.recordOutcome(each.result)
		if open, _ := agent.refusedSteps(); !slices.Equal(open, each.open) {
			t.Fatalf("after %+v the open steps are %q, not %q", each.result, open, each.open)
		}
	}
}
