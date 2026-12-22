//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// A prompt program's export names the agents its runs launched, which the vault's definition does not (program_launched.go).

package sidecar_test

import (
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The person's prompt and three agents under it export as one program of four, each launched agent with its own model,
// tools and instructions, none where the launch gave none, and the launch's edge, and the history's runs name the same
// four. An agent of a private run and another session's are in neither, and the vault keeps its one version (MERGE-13;
// QD-1647).
func TestProgramExportNamesLaunchedAgents(t *testing.T) {
	host := newTestProgramHost(t)
	sidecar.UnreviewedLaunchesForTest(host.harness)
	lead, _ := host.newSession("lead")
	id := *sidecar.HarnessAgentProgramForTest(lead)
	host.prompt(lead, testProgramPersonPid, true, sidecar.HarnessPromptModePrompt, "Plan the quarterly report")
	launch := func(parent sidecar.HarnessAgent, spec *sidecar.HarnessLaunchSpec) sidecar.HarnessAgent {
		t.Helper()
		child, err := host.harness.Launch(t.Context(), parent.Id(), spec)
		if err != nil {
			t.Fatal(err)
		}
		host.idle(child)
		return child
	}
	researcher := launch(lead, &sidecar.HarnessLaunchSpec{Name: "researcher", Model: testProgramModel, Instructions: "Collect the sales figures."})
	checker := launch(researcher, &sidecar.HarnessLaunchSpec{Name: "checker", Model: testProgramModel, Instructions: "Check each figure.", Paths: []string{"figures"}})
	launch(lead, &sidecar.HarnessLaunchSpec{Name: "helper", Model: testProgramModel})
	private := launch(lead, &sidecar.HarnessLaunchSpec{Name: "diary", Model: testProgramModel, Instructions: "Read the person's notes."})
	if err := host.runs.Mark(t.Context(), private.Run().Id(), "private"); err != nil {
		t.Fatal(err)
	}
	other, _ := host.newSession("other")
	host.prompt(other, testProgramPersonPid, true, sidecar.HarnessPromptModePrompt, "Book the venue")
	launch(other, &sidecar.HarnessLaunchSpec{Name: "caller", Model: testProgramModel, Instructions: "Call the venue."})
	if err := host.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}

	stored := host.programVersion(id).Program
	program, agents, err := host.store.LaunchedForTest(t.Context(), host.runs, id)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"lead": stored.Agents[0].Spec.Instructions, "researcher": "Collect the sales figures.", "checker": "Check each figure.", "helper": ""}
	if len(program.Agents) != len(want) || program.Entry != "lead" || program.Name != stored.Name {
		t.Fatalf("the exported definition: %+v", program)
	}
	for _, agent := range program.Agents {
		if instructions, ok := want[agent.Spec.Name]; !ok || agent.Spec.Instructions != instructions || agent.Spec.Model == "" || agent.Spec.Profile != sidecar.HarnessProfileLocal {
			t.Errorf("exported agent %+v", agent.Spec)
		}
	}
	edges := []sidecar.ProgramEdge{{From: "lead", To: "researcher", Kind: sidecar.ProgramEdgeLaunches}, {From: "researcher", To: "checker", Kind: sidecar.ProgramEdgeLaunches},
		{From: "lead", To: "helper", Kind: sidecar.ProgramEdgeLaunches}}
	if !slices.Equal(program.Edges, edges) {
		t.Errorf("exported edges %+v", program.Edges)
	}
	if err := program.Validate(nil); err != nil {
		t.Errorf("the exported definition is refused: %v", err)
	}
	for _, agent := range []sidecar.HarnessAgent{lead, researcher, checker, private} {
		if agents[agent.Run().Id()] != agent.Name() {
			t.Errorf("%s's run reads as %q's", agent.Name(), agents[agent.Run().Id()])
		}
	}
	if versions := host.versionsOf(id); len(versions) != 1 || len(stored.Agents) != 1 {
		t.Errorf("the vault holds %d versions, the newest with agents %+v", len(versions), stored.Agents)
	}
}
