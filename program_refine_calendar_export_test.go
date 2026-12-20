//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// HIMP-14 uses the calendar flow's synthetic host, transport, signed phone decision and real gate.
package sidecar

import (
	"context"
	"fmt"
	"testing"
)

// Start a trusted program through its normal entry point. The reference and both probes ask
// for the same calendar write as the kept run. Only the kept run can reach the approval gate.
func StartRefinedCalendarForTest(t *testing.T, args *CalendarFlowWorldArgsForTest, arguments string) *CalendarFlowWorldForTest {
	t.Helper()
	router := newHarnessScriptedRouter(t)
	setup := *args
	setup.Router = router
	world := NewCalendarFlowWorldForTest(t, &setup, harnessTestModel)
	world.agent.Close()
	program := testRunProgram(true)
	program.Agents[0].Spec.Tools = []string{CalendarToolAdd}
	program.Agents[0].Spec.Instructions = "Put the weekly release on the calendar."
	run, err := NewProgramRun(&ProgramRunSources{
		Program: func(ctx context.Context, id Id) (*ProgramVersion, error) {
			if id != program.Id {
				return nil, ErrProgramNotFound
			}
			return &ProgramVersion{Program: program, EntryId: NewId(), Source: RecordSourceApprover}, nil
		},
		Harness: func() (*Harness, error) { return world.harness, nil },
		refinement: func(ctx context.Context, id Id, harness *Harness) (*InferCatalogResolution, error) {
			return harness.modelEntry(ctx, harnessTestModel)
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	started := func(harness *Harness, id Id) {
		agent, ok := harness.agentOf(id)
		if !ok {
			t.Fatal("no program agent")
		}
		world.agent = agent
		world.log = harnessCollect(t, agent)
		pin, err := agent.refinementPin()
		if err != nil {
			t.Fatal(err)
		}
		add := func(call string) *harnessScriptedCall {
			return harnessToolsCall([3]string{call, CalendarToolAdd, arguments})
		}
		diff := func(text string) *harnessScriptedCall {
			return harnessTextCall(fmt.Sprintf(`{"pinned":%q,"instructions":%q}`, pin, text))
		}
		router.script(
			add("reference"), harnessTextCall("The event would be added."),
			diff("Check the title."), add("workflow"), harnessTextCall("Title checked."),
			diff("Check the date."), add("requirements"), harnessTextCall("Date checked."),
			diff("Check the title and date."), add("delivery"),
			harnessTextCall("Waiting for calendar approval."), harnessTextCall("Added once."),
		)
	}
	if _, err := run.Start(t.Context(), &ProgramRunArgs{Program: program.Id, Inputs: testRunInputs(), Confirmed: true, started: started}); err != nil {
		t.Fatal(err)
	}
	return world
}
