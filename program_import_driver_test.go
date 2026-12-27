//go:build !ios_extension && !sidecar_http && !js

package sidecar

// An import's harness started in its room (program_import_driver.go).

import (
	"errors"
	"testing"
)

// The room's own start reaches the pack's harness whole, each message asks the room's owner first, and a start that
// fails answers no import at all.
func TestProgramImportDriver(t *testing.T) {
	world := newHarnessDrivenTestWorld(t, HarnessDrivenClaude, func(string) []*HarnessDrivenStepForTest { return []*HarnessDrivenStepForTest{{Say: "Hello."}} })
	world.driven.Close()
	<-world.driven.Done()
	var standing error = ErrComputeComponentUnavailable
	driver := &harnessImportDriver{harness: func() (*Harness, error) { return world.harness, standing }}
	container := &harnessDrivenTestContainer{program: world.program}
	start := &ProgramImportDriverStart{Name: "stackpack-2", Harness: "claude", Model: harnessTestModel, Container: container,
		User: "1000:1000", Home: "/home/agent", Workspace: "/work", Environment: map[string]string{"STACK_COLOR": "blue"}, Check: world.check}
	if driven, err := driver.StartImport(t.Context(), start); driven != nil || !errors.Is(err, ErrComputeComponentUnavailable) {
		t.Fatalf("an import started before the enclave's Harness stood: %v %v", driven, err)
	}
	standing = nil
	for name, broken := range map[string]*ProgramImportDriverStart{
		"no start": nil, "no container": {Name: start.Name, Harness: "claude", Model: start.Model, User: start.User, Home: start.Home, Workspace: start.Workspace, Check: world.check},
	} {
		if driven, err := driver.StartImport(t.Context(), broken); driven != nil || !errors.Is(err, ErrHarnessDrivenStart) {
			t.Errorf("%s: answered %v, %v", name, driven, err)
		}
	}
	driven, err := driver.StartImport(t.Context(), start)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(driven.Close)
	if agent := driven.Agent(); agent.Name != start.Name || agent.Status != AgentStateIdle || agent.Model != harnessTestModel {
		t.Errorf("the import's agent is %+v", agent)
	}
	if about := driven.Commands()["/office-hours"]; about == "" || driven.Attached() {
		t.Errorf("the import lists %v, attached %v", driven.Commands(), driven.Attached())
	}
	spec := container.spec(t)
	if spec.User != start.User || spec.Dir != start.Workspace {
		t.Errorf("the harness runs as %q in %q", spec.User, spec.Dir)
	}
	before := world.checked()
	world.driven = driven.(*HarnessDriven)
	world.log = harnessCollect(t, world.driven.agent)
	world.say(t, "Hello.")
	world.settled(t, HarnessStopEnded)
	if world.checked() != before+1 {
		t.Errorf("the import's owner was asked %d times", world.checked()-before)
	}
}
