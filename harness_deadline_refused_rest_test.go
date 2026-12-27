//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The refused files (§35.7) that no recorded call of the agent's own tells of: a child's that was closed since, one of a
// write that waited for the person, and a change of a file that stood there before.
package sidecar

import (
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The registry as a device's store lists it, the oldest run first, so a child is opened again after its parent.
type testRefusedOpenRuns struct {
	*harnessTestOpenRuns
	first Id
}

func (self *testRefusedOpenRuns) List() ([]*harnessOpenRun, error) {
	runs, err := self.harnessTestOpenRuns.List()
	slices.SortStableFunc(runs, func(a, b *harnessOpenRun) int {
		switch self.first {
		case a.AgentId:
			return -1
		case b.AgentId:
			return 1
		}
		return 0
	})
	return runs, err
}

// DUE-6. A child that no plan step launched was refused a file of its parent's plan, and ended. The parent opened again
// after a restart is held to the file, whether the child was closed before or is opened again too, and delivers its first
// pass with it. A refusal from before the person's last request holds back nothing, though the child is opened again.
func TestHarnessDeadlineHoldsAnEndedChildsRefusalAfterARestart(t *testing.T) {
	for _, each := range []struct {
		workspace string
		closed    bool
		asked     bool
	}{{closed: true}, {workspace: "shared", closed: true}, {}, {closed: true, asked: true}, {asked: true}} {
		specs := map[string]*HarnessToolSpec{"write": harnessToolSpecs["write"], AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan]}
		openRuns := &testRefusedOpenRuns{harnessTestOpenRuns: newHarnessTestOpenRuns()}
		world := newHarnessTestWorld(t, nil, specs, &HarnessArgs{OpenRuns: openRuns})
		t.Cleanup(func() { world.clock.Advance(time.Second) })
		lead := world.agent(t, &HarnessAgentSpec{Name: "lead"}).(*harnessAgent)
		openRuns.first = lead.id
		world.router.script(harnessToolsCall(testRefusedPlan("doing")), harnessTextCall("The totals go to a child."))
		harnessPromptIdle(t, lead, "Work out the figures in 60 minutes")
		if err := lead.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		const own = `{"goal":"Write the totals","done":"They parse","first_pass":["t"],"estimate":1,"deadline":"30 minutes","steps":[{"id":"t","title":"Totals","state":"doing","makes":["a.json"],"estimate":1}]}`
		world.router.script(
			// the child, which writes nothing before its own plan
			harnessToolsCall([3]string{"own", AgentToolWorkPlan, own}),
			harnessToolsCall([3]string{"broken", "write", `{"path":"a.json","content":"{\"totals\":"}`}),
			harnessTextCall("The totals are there."),
			// its answer wakes the lead
			harnessTextCall("The totals are said to be there."),
		)
		child, err := world.harness.Launch(t.Context(), lead.Id(), &HarnessLaunchSpec{Name: "totals", Model: harnessTestModel,
			Instructions: "Write the totals.", Workspace: each.workspace, Paths: []string{"a.json"}, Tools: []string{"write", AgentToolWorkPlan}})
		if err != nil {
			t.Fatal(err)
		}
		for _, agent := range []HarnessAgent{child, lead} {
			if err := agent.WaitForIdle(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		want := map[string]bool{"a.json": true}
		if held := lead.refusedFiles(); !maps.Equal(held, want) {
			t.Fatalf("%+v: the lead is held to %v, not %v", each, held, want)
		}
		if each.asked {
			world.clock.Advance(time.Minute)
			world.router.script(harnessTextCall("Two parts."))
			harnessPromptIdle(t, lead, "How many parts are there?")
			if err := lead.WaitForIdle(t.Context()); err != nil {
				t.Fatal(err)
			}
			want = map[string]bool{}
		}
		opened := 2
		if each.closed {
			child.Close()
			opened = 1
		}
		before := len(world.router.made())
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
		if err != nil || len(reopened) != opened {
			t.Fatalf("%+v: reopened %d, not %d: %v", each, len(reopened), opened, err)
		}
		i := slices.IndexFunc(reopened, func(agent HarnessAgent) bool { return agent.Id() == lead.Id() })
		if i < 0 {
			t.Fatalf("%+v: the lead was not opened again", each)
		}
		again := reopened[i].(*harnessAgent)
		if held := again.refusedFiles(); !maps.Equal(held, want) {
			t.Fatalf("%+v: the lead opened again is held to %v, not %v", each, held, want)
		}
		if each.asked {
			continue
		}
		world.router.script(
			harnessToolsCall([3]string{"charts", "write", `{"path":"b.json","content":"{\"charts\":[]}"}`}),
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
			t.Fatalf("%+v: the lead opened again made %d calls, not 5, and delivered %+v", each, len(calls), results)
		}
		testRefusedTold(t, calls, 3)
		if len(results) != 1 || results[0].Stage != "delivered" || results[0].Checks != "passed" {
			t.Fatalf("%+v: the lead opened again delivered %+v", each, results)
		}
		if files := testRefusedCheckpoint(t, world, again, results[0]); !slices.Equal(files, []string{"a.json", "b.json"}) {
			t.Fatalf("%+v: the first pass holds %q", each, files)
		}
	}
}

// DUE-6. A write waits for the person, who edits the file or is asked for a yes, and is refused only then, since it
// doesn't parse. The agent is held to the file from there on, and so is the one a restart opens from its journal, until
// the next write that waited lands.
func TestHarnessDeadlineHoldsAFileRefusedAfterAWait(t *testing.T) {
	for _, edited := range []bool{true, false} {
		specs := map[string]*HarnessToolSpec{"write": harnessToolSpecs["write"]}
		approval := newHarnessApprovalWorld(t, nil)
		network := &fileEditTestNetwork{harnessTestNetwork: newHarnessTestNetwork(), registry: &fileEditors{sessions: map[string]*fileOpenSession{}}}
		args := &HarnessArgs{Network: network}
		if !edited {
			request, write := approval.request(t), &harnessWriteTool{}
			specs["write"] = harnessTestSpec(&harnessTestOutwardTool{harnessTestTool: &harnessTestTool{name: "write", schema: write.Schema(),
				tier: HarnessToolTierOutward, execute: write.Execute,
				outward: func(*HarnessCall, []byte) (*HarnessAuthorizeRequest, error) {
					again := *request
					return &again, nil
				}}}, false, HarnessProfileLocal)
			args = &HarnessArgs{Gate: approval.gate, Approvals: approval.approvals}
		}
		world := newHarnessTestWorld(t, nil, specs, args)
		t.Cleanup(func() { world.clock.Advance(time.Second) })
		world.harness.reviewSettings = harnessTestSingleWorkerSettings
		approval.gate.runs = world.runs
		agent := world.agent(t, nil).(*harnessAgent)
		log := harnessCollect(t, agent)
		editor := &fileOpenSession{device: network.identity.SidecarId, holdKey: fileHoldKey{workspace: agent.workspace, path: "a.json"}}
		network.registry.sessions["editor"] = editor
		for i, each := range []struct {
			call, write string
			want        map[string]bool
		}{
			{call: "broken", write: `{"path":"./a.json","content":"{\"totals\":"}`, want: map[string]bool{"a.json": true}},
			{call: "mended", write: `{"path":"./a.json","content":"{\"totals\":[]}"}`, want: map[string]bool{}},
		} {
			if edited {
				network.registry.hold(editor, true)
			}
			world.router.script(harnessToolsCall([3]string{each.call, "write", each.write}), harnessTextCall("It waits."), harnessTextCall("Noted."))
			if i == 0 {
				harnessPromptIdle(t, agent, "Write the totals")
			} else {
				// the same request goes on, and its next write needs a yes of its own
				approval.gate.stateLock.Lock()
				approval.gate.approvalId = NewId()
				approval.gate.stateLock.Unlock()
				if err := agent.deliverStepMessage(t.Context(), HarnessRunOrigin(agent.run.Id(), agent.id, false), "Write them again", nil); err != nil {
					t.Fatal(err)
				}
			}
			parked := log.until(t, HarnessEventCallParked)
			view := parked[len(parked)-1].ParkedCall()
			if err := agent.WaitForIdle(t.Context()); err != nil {
				t.Fatal(err)
			}
			if edited {
				network.registry.hold(editor, false)
			} else {
				approval.approvals.decide(view.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
			}
			agent.parkedWorkers.Wait()
			if err := agent.WaitForIdle(t.Context()); err != nil {
				t.Fatal(err)
			}
			if held := agent.refusedFiles(); !maps.Equal(held, each.want) {
				t.Fatalf("edited %t: after %q the agent is held to %v, not %v", edited, each.call, held, each.want)
			}
			nodes, err := (&harnessTestRunReader{journal: world.journal}).Nodes(t.Context(), agent.run.Id())
			if err != nil {
				t.Fatal(err)
			}
			again := &harnessAgent{harness: world.harness, id: agent.id, run: agent.run}
			if err := again.restoreDeadline(nodes); err != nil {
				t.Fatal(err)
			}
			if held := again.refusedFiles(); !maps.Equal(held, each.want) {
				t.Fatalf("edited %t: after %q the agent opened again is held to %v, not %v", edited, each.call, held, each.want)
			}
		}
	}
}

// DUE-6. The step's file stood there before the run, and the agent's one change of it was refused. The file parses, but
// it is not the step's work: the minutes stay in the clock the agent reads next, until a change of the file lands, the
// agent's or a command's.
func TestHarnessDeadlineKeepsAStepWhoseEditWasRefused(t *testing.T) {
	plan := func(a, b string) string {
		return `{"goal":"Work out the figures","done":"Every part parses","first_pass":["a","b"],"estimate":10,"deadline":"60 minutes","steps":[{"id":"a","title":"Totals","state":"` + a +
			`","makes":["a.json"],"estimate":7},{"id":"b","title":"Charts","state":"` + b + `","after":["a"],"makes":["b.json"],"estimate":3}]}`
	}
	for _, command := range []bool{false, true} {
		world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{
			"write": harnessToolSpecs["write"], "edit": harnessToolSpecs["edit"], AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan],
		}, nil)
		t.Cleanup(func() { world.clock.Advance(time.Second) })
		agent := world.agent(t, nil).(*harnessAgent)
		if _, err := agent.workspace.WriteFile("a.json", []byte(`{"totals":[]}`)); err != nil {
			t.Fatal(err)
		}
		world.router.script(
			harnessToolsCall([3]string{"plan", AgentToolWorkPlan, plan("doing", "todo")}),
			harnessToolsCall([3]string{"broken", "edit", `{"path":"./a.json","edits":[{"oldText":"[]","newText":"["}]}`}),
			harnessToolsCall([3]string{"claim", AgentToolWorkPlan, plan("done", "doing")}),
			harnessTextCall("The charts come next."),
		)
		harnessPromptIdle(t, agent, "Work out the figures in 60 minutes")
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		if failed := agent.failedSteps(); !maps.Equal(failed, map[string]bool{"a": true}) {
			t.Fatalf("the steps still to make are %v, not a", failed)
		}
		if meter := agent.deadlineMeter(world.clock.Now()).text(); meter != "0 of 60 min · first pass 0 of 2 · about 10 min for it" {
			t.Fatalf("the clock reads %q", meter)
		}
		// the next check starts anew, and knows still which file the refusal left as it was
		agent.startAmplifier()
		steps, _ := agent.run.work.deadlinePlan()
		agent.checkStepOutputs(steps.Steps)
		if failed := agent.failedSteps(); !maps.Equal(failed, map[string]bool{"a": true}) {
			t.Fatalf("once a new check started the steps still to make are %v, not a", failed)
		}
		if command {
			if _, err := agent.workspace.WriteFile("a.json", []byte(`{"totals":[7]}`)); err != nil {
				t.Fatal(err)
			}
		} else {
			agent.recordOutcome(&harnessCallResult{writtenPath: "a.json"})
		}
		steps, _ = agent.run.work.deadlinePlan()
		agent.checkStepOutputs(steps.Steps)
		if failed := agent.failedSteps(); len(failed) != 0 {
			t.Fatalf("command %t: once the file changed the steps still to make are %v", command, failed)
		}
		if remaining := agent.remainingPass().Steps; len(remaining) != 1 || remaining[0].Id != "b" {
			t.Fatalf("command %t: once the file changed the pass still holds %+v", command, remaining)
		}
	}
}
