//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Who else holds a first pass for a refused file (§35.7): the agent opened again after a restart, the agents above the one
// that was refused, and the runner of a template's agent.
package sidecar

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

// The words that hold a first pass for testRefusedPlan's first step.
const testRefusedOpen = "finish the first pass first: step a is open"

// Fails unless the requests from the count told on, and no earlier one, hold the open step's words.
func testRefusedTold(t *testing.T, calls []*InferRequest, told int) {
	t.Helper()
	for i, call := range calls {
		data, err := json.Marshal(call.Messages)
		if err != nil {
			t.Fatal(err)
		}
		if held := strings.Contains(string(data), testRefusedOpen); held != (told <= i) {
			t.Errorf("request %d says %q %t: %s", i, testRefusedOpen, held, data)
		}
	}
}

// DUE-6. A daemon that stops after a write was refused leaves the refusal in the run's journal. The run opened again calls
// every step done, and is held to the missing file as it was before: it is told the open step, and its first pass is
// delivered with both files. What the person asked before their last request holds back nothing.
func TestHarnessDeadlineHoldsARefusedFileAfterARestart(t *testing.T) {
	for _, asked := range []bool{false, true} {
		specs := map[string]*HarnessToolSpec{
			"write": harnessToolSpecs["write"], "edit": harnessToolSpecs["edit"], AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan],
		}
		openRuns := newHarnessTestOpenRuns()
		world := newHarnessTestWorld(t, nil, specs, &HarnessArgs{OpenRuns: openRuns})
		t.Cleanup(func() { world.clock.Advance(time.Second) })
		agent := world.agent(t, nil).(*harnessAgent)
		// a.json is refused, b.json is written and its edit refused, and c.json is refused and then written
		script := []*harnessScriptedCall{
			harnessToolsCall(testRefusedPlan("doing")),
			harnessToolsCall([3]string{"totals", "write", `{"path":"./a.json","content":"{\"totals\":"}`},
				[3]string{"charts", "write", `{"path":"b.json","content":"{\"charts\":[]}"}`},
				[3]string{"notes", "write", `{"path":"c.json","content":"{"}`}),
			harnessToolsCall([3]string{"edit", "edit", `{"path":"b.json","edits":[{"oldText":"[]","newText":"["}]}`},
				[3]string{"notes-again", "write", `{"path":"c.json","content":"{}"}`}),
			harnessTextCall("The totals are still open."),
		}
		if asked {
			script = append(script, harnessTextCall("Two parts."))
		}
		world.router.script(script...)
		harnessPromptIdle(t, agent, "Work out the figures in 60 minutes")
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		want := map[string]bool{"a.json": true, "b.json": true}
		if held := agent.refusedFiles(); !maps.Equal(held, want) {
			t.Fatalf("the agent was refused %v, not %v", held, want)
		}
		if asked {
			world.clock.Advance(time.Minute)
			harnessPromptIdle(t, agent, "How many parts are there?")
			if err := agent.WaitForIdle(t.Context()); err != nil {
				t.Fatal(err)
			}
			want = map[string]bool{}
		}
		before := len(world.router.made())
		if before != len(script) {
			t.Fatalf("asked %t: %d calls before the restart, not %d", asked, before, len(script))
		}
		world.harness.Close()
		restarted, err := NewHarness(&HarnessArgs{Router: world.router, Journal: world.journal, Skill: world.skill, Runs: world.runs,
			Clock: world.clock, Tools: specs, TurnHooks: map[string]HarnessTurnHook{}, RunBudgets: world.runBudgets,
			WorkspaceParent: t.TempDir(), OpenRuns: openRuns, RunReader: &harnessTestRunReader{journal: world.journal}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(restarted.Close)
		restarted.reviewSettings = harnessTestSingleWorkerSettings
		reopened, err := restarted.Reopen(t.Context())
		if err != nil || len(reopened) != 1 {
			t.Fatalf("asked %t: reopened %d: %v", asked, len(reopened), err)
		}
		again := reopened[0].(*harnessAgent)
		if held := again.refusedFiles(); !maps.Equal(held, want) {
			t.Fatalf("asked %t: the run opened again was refused %v, not %v", asked, held, want)
		}
		if asked {
			continue
		}
		world.router.script(
			harnessToolsCall([3]string{"charts-again", "write", `{"path":"b.json","content":"{\"charts\":[]}"}`}),
			harnessToolsCall(testRefusedPlan("done")),
			harnessTextCall("Both are ready."),
			harnessToolsCall([3]string{"mended", "write", `{"path":"a.json","content":"{\"totals\":[]}"}`}),
			harnessTextCall("Now both are ready."),
		)
		if err := again.deliverStepMessage(t.Context(), HarnessRunOrigin(again.run.Id(), again.id, false), "Go on with the charts", nil); err != nil {
			t.Fatal(err)
		}
		if err := again.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		calls, results := world.router.made()[before:], again.delivery.results
		if len(calls) != 5 {
			t.Fatalf("the run opened again made %d calls, not 5, and delivered %+v", len(calls), results)
		}
		testRefusedTold(t, calls, 3)
		if len(results) != 1 || results[0].Stage != "delivered" || results[0].Checks != "passed" {
			t.Fatalf("the run opened again delivered %+v", results)
		}
		if files := testRefusedCheckpoint(t, world, again, results[0]); !slices.Equal(files, []string{"a.json", "b.json"}) {
			t.Fatalf("the first pass holds %q", files)
		}
	}
}

// DUE-6. A child was refused the file of a step in its parent's plan and says it is written. The parent, which calls the
// step done, is held to the file as if the write had been its own, whether the child shares its folder or not.
func TestHarnessDeadlineHoldsTheFirstPassForAChildsRefusedFile(t *testing.T) {
	for _, workspace := range []string{"shared", ""} {
		world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{
			"write": harnessToolSpecs["write"], AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan],
		}, nil)
		t.Cleanup(func() { world.clock.Advance(time.Second) })
		parent := world.agent(t, &HarnessAgentSpec{Name: "lead"}).(*harnessAgent)
		world.router.script(harnessToolsCall(testRefusedPlan("doing")), harnessTextCall("The totals go to a child."))
		harnessPromptIdle(t, parent, "Work out the figures in 60 minutes")
		if err := parent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		const own = `{"goal":"Write the totals","done":"They parse","first_pass":["t"],"estimate":1,"deadline":"30 minutes","steps":[{"id":"t","title":"Totals","state":"doing","makes":["a.json"],"estimate":1}]}`
		world.router.script(
			// the child
			harnessToolsCall([3]string{"own", AgentToolWorkPlan, own}),
			harnessToolsCall([3]string{"broken", "write", `{"path":"a.json","content":"{\"totals\":"}`}),
			harnessTextCall("The totals are there."),
			// its answer wakes the parent
			harnessToolsCall([3]string{"charts", "write", `{"path":"b.json","content":"{\"charts\":[]}"}`}),
			harnessToolsCall(testRefusedPlan("done")),
			harnessTextCall("Both are ready."),
			harnessToolsCall([3]string{"mended", "write", `{"path":"a.json","content":"{\"totals\":[]}"}`}),
			harnessTextCall("Now both are ready."),
		)
		child, err := world.harness.Launch(t.Context(), parent.Id(), &HarnessLaunchSpec{Name: "totals", Model: harnessTestModel,
			Instructions: "Write the totals.", Workspace: workspace, Paths: []string{"a.json"}, Tools: []string{"write", AgentToolWorkPlan}})
		if err != nil {
			t.Fatal(err)
		}
		if err := child.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := parent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		calls, results := world.router.made(), parent.delivery.results
		if len(calls) != 10 {
			t.Fatalf("workspace %q: %d calls, not 10, and the parent delivered %+v", workspace, len(calls), results)
		}
		testRefusedTold(t, calls, 8)
		if len(results) != 1 || results[0].Stage != "delivered" || results[0].Checks != "passed" {
			t.Fatalf("workspace %q: the parent delivered %+v", workspace, results)
		}
		if files := testRefusedCheckpoint(t, world, parent, results[0]); !slices.Equal(files, []string{"a.json", "b.json"}) {
			t.Fatalf("workspace %q: the first pass holds %q", workspace, files)
		}
	}
}

// The end of a plan step's child names the step's refused file in the parent's journal, and a parent opened again reads
// it there, until its next request.
func TestHarnessDeadlineKeepsAChildsRefusalInItsStepsEnd(t *testing.T) {
	specs := harnessAgentTestSpecs()
	specs["write"] = harnessToolSpecs["write"]
	world := newHarnessTestWorld(t, nil, specs, nil)
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	parent := world.agent(t, &HarnessAgentSpec{Name: "lead"}).(*harnessAgent)
	held := harnessTextCall("The totals go to a child.")
	held.release = make(chan struct{})
	world.router.script(held)
	harnessPromptIdle(t, parent, "Work out the figures in 60 minutes")
	harnessLaunchRequest(t, world.router)
	world.router.script(
		harnessToolsCall([3]string{"broken", "write", `{"path":"a.json","content":"{\"totals\":"}`}, [3]string{"notes", "write", `{"path":"c.json","content":"{"}`}),
		harnessTextCall("The totals are there."),
		harnessTextCall("Noted."),
	)
	receipt := &harnessStepReceipt{Goal: 1, Step: "a", Launch: "totals", State: AgentWorkDoing}
	spec := &HarnessLaunchSpec{Name: "totals", Model: harnessTestModel, Instructions: "Write the totals.", Tools: []string{"write"}}
	spec.place = parent.newStepPlace(receipt, AgentWorkStep{Id: "a", Title: "Totals", Makes: []string{"./a.json"}}, spec)
	child, err := world.harness.launchStep(t.Context(), parent.Id(), spec, receipt)
	if err != nil {
		t.Fatal(err)
	}
	if err := child.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	ended := func() *harnessStepReceipt {
		parent.stateLock.Lock()
		defer parent.stateLock.Unlock()
		for _, item := range parent.steering {
			if item.step != nil {
				return item.step
			}
		}
		return nil
	}()
	close(held.release)
	if err := parent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if ended == nil || ended.State != AgentWorkDone || !slices.Equal(ended.Refused, []string{"a.json"}) || len(receipt.Refused) != 0 {
		t.Fatalf("the step ended as %+v", ended)
	}
	now := world.clock.Now()
	node := func(kind string, value any) *HarnessJournalNode {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return &HarnessJournalNode{AgentId: parent.id, RunId: parent.run.Id(), Entry: NewHarnessPiCustomEntry(NewHarnessPiEntryId(), "", now, kind, data)}
	}
	clock := func(revision uint64, requested time.Time) *HarnessJournalNode {
		return node(harnessDeadlineEntry, HarnessDeadline{Run: parent.run.Id(), Requested: requested, Due: requested.Add(time.Hour), Source: HarnessDeadlinePerson, Revision: revision})
	}
	nodes := []*HarnessJournalNode{clock(1, now), node(harnessStepEntry, ended), clock(2, now), clock(3, now.Add(time.Minute))}
	for _, each := range []struct {
		count int
		files map[string]bool
	}{{count: 1, files: map[string]bool{}}, {count: 3, files: map[string]bool{"a.json": true}}, {count: 4, files: map[string]bool{}}} {
		again := &harnessAgent{harness: world.harness, id: parent.id, run: parent.run}
		if err := again.restoreDeadline(nodes[:each.count]); err != nil {
			t.Fatal(err)
		}
		if files := again.refusedFiles(); !maps.Equal(files, each.files) {
			t.Fatalf("after %d entries the parent is held to %v, not %v", each.count, files, each.files)
		}
	}
}

// A write ends a refusal where the file then is: a child's own for the child alone, one in the folder the agents share for
// all of them. What an internal attempt or a later item's child was refused is no concern of the agent above.
func TestHarnessDeadlineRefusalEndsWhereTheFileIs(t *testing.T) {
	folder := &harnessWorkspaceRef{}
	agent := func(parent *harnessAgent, workspace *harnessWorkspaceRef, spec *HarnessAgentSpec) *harnessAgent {
		return &harnessAgent{id: NewId(), parent: parent, workspaceRef: workspace, spec: spec}
	}
	lead := agent(nil, folder, &HarnessAgentSpec{})
	first, second := agent(lead, &harnessWorkspaceRef{}, &HarnessAgentSpec{}), agent(lead, &harnessWorkspaceRef{}, &HarnessAgentSpec{})
	beside, below := agent(lead, folder, &HarnessAgentSpec{}), agent(first, &harnessWorkspaceRef{}, &HarnessAgentSpec{})
	attempt, later := agent(lead, folder, &HarnessAgentSpec{attemptDir: "/tmp/ur-attempt-test"}), agent(lead, folder, &HarnessAgentSpec{laterStep: true})
	for i, each := range []struct {
		change func(string)
		lead   bool
		first  bool
	}{
		{change: attempt.noteRefused},
		{change: later.noteRefused},
		{change: first.noteRefused, lead: true, first: true},
		{change: second.noteRefused, lead: true, first: true},
		{change: first.noteWritten, lead: true},
		{change: second.noteWritten},
		{change: below.noteRefused, lead: true, first: true},
		{change: beside.noteWritten, first: true},
		{change: below.noteRefused, lead: true, first: true},
		{change: lead.noteWritten, first: true},
		{change: below.noteWritten},
	} {
		each.change("a.json")
		if held := lead.refusedFiles()["a.json"]; held != each.lead {
			t.Fatalf("change %d: the lead is held to the file %t", i, held)
		}
		if held := first.refusedFiles()["a.json"]; held != each.first {
			t.Fatalf("change %d: the first child is held to the file %t", i, held)
		}
	}
}

// An attempt that calls a step done although its file's write was refused is no finished work, whatever the checks would
// say of the tree without the file. The next attempt reads the open step, passes with the file, and a run whose agent never
// writes it ends after its attempts by the step's name, with nothing to push.
func TestProgramTemplateAgentKeepsARefusedFilesStepOpen(t *testing.T) {
	const open = "finish the first pass first: step a is open\na.json isn't there: its write was refused, since it doesn't parse"
	for _, mended := range []bool{true, false} {
		// the file tools are the agents' container's on an enclave alone, so this one works in the test's own folder
		write := *harnessToolSpecs["write"]
		write.Profiles = []HarnessProfile{HarnessProfileEnclave}
		write.New = func(*Harness) (HarnessTool, error) { return &harnessWriteTool{}, nil }
		calls := []*harnessScriptedCall{
			harnessToolsCall(testRefusedPlan("doing")),
			harnessToolsCall([3]string{"broken", "write", `{"path":"a.json","content":"{\"totals\":"}`}, [3]string{"fix", harnessToolBash, `{"command":"fix"}`}),
			harnessToolsCall(testRefusedPlan("done")),
			harnessTextCall("Both are ready."),
		}
		if mended {
			calls = append(calls, harnessToolsCall([3]string{"mended", "write", `{"path":"a.json","content":"{\"totals\":[]}"}`}), harnessTextCall("Now both are ready."))
		} else {
			calls = append(calls, harnessTextCall("It needs no totals."), harnessTextCall("It needs no totals."))
		}
		container := &templateAgentTestContainer{tree: map[string]string{"api/user.go": "old", ".golangci.yml": "errcheck: on"}}
		ctx, start, run, tools, world := newTemplateAgentTestTools(t, container, map[string]*HarnessToolSpec{
			harnessToolBash: harnessToolSpecs[harnessToolBash], AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan], "write": &write,
		}, calls...)
		run.recheck = func(context.Context) (uint64, int, error) { return 90 * harnessRunBudgetTestWorstCase, 8, nil }
		agent, err := newProgramTemplateAgent(start, world.harness, templateAgentTestFolder)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(agent.close)
		work := &templateAgentTestWork{templateTestRunWork: tools, agent: agent, container: container}
		run.work = work
		result, err := run.run(ctx)
		if made := len(world.router.made()); made != len(calls) {
			t.Fatalf("mended %t: %d calls by the agent, not %d: %+v, error %v", mended, made, len(calls), result, err)
		}
		if len(work.requests) < 2 || work.requests[1].Failure != open {
			t.Fatalf("mended %t: the attempts were asked %+v", mended, work.requests)
		}
		outcome := templateRunOutcome("Guardrails", result, err)
		if mended {
			if err != nil || result.attempts != 2 || result.fixed != 1 || result.tree["api/user.go"] != "fixed" || outcome.State != ProgramTemplateRunPassed {
				t.Fatalf("the mended run came to %+v, error %v", result, err)
			}
			continue
		}
		if err == nil || result.tree != nil || result.attempts != 3 || !slices.Equal(result.failures, []string{open, open, open}) {
			t.Fatalf("the run without its file came to %+v, error %v", result, err)
		}
		if outcome.State != ProgramTemplateRunFailed || outcome.Words != "Check failed: step a is open" {
			t.Fatalf("its result is %+v", outcome)
		}
	}
}
