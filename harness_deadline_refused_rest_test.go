//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The refused files (§35.7) that no recorded call of the agent's own tells of: a child's that was closed since.
package sidecar

import (
	"maps"
	"slices"
	"testing"
	"time"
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
		world.router.script(
			// the child
			harnessToolsCall([3]string{"broken", "write", `{"path":"a.json","content":"{\"totals\":"}`}),
			harnessTextCall("The totals are there."),
			// its answer wakes the lead
			harnessTextCall("The totals are said to be there."),
		)
		child, err := world.harness.Launch(t.Context(), lead.Id(), &HarnessLaunchSpec{Name: "totals", Model: harnessTestModel,
			Instructions: "Write the totals.", Workspace: each.workspace, Paths: []string{"a.json"}, Tools: []string{"write"}})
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
