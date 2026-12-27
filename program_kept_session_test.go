//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar_test

// A session's approved work kept as its program's next version.

import (
	"errors"
	"testing"

	sidecar "github.com/urnetwork/sidecar"
)

// An approved plan becomes the prompt program's next version, the person's act, with nothing of the run's progress in
// it. The same graph writes no second version, and a plan holding a secret writes none.
func TestProgramSessionKeepsApprovedWork(t *testing.T) {
	host := newTestProgramHost(t)
	agent, _ := host.newSession("planner")
	host.prompt(agent, testProgramPersonPid, true, sidecar.HarnessPromptModePrompt, "Cut the release")
	program := *sidecar.HarnessAgentProgramForTest(agent)
	first := host.programVersion(program)
	session := host.records.HarnessPrograms.(*sidecar.ProgramSession)
	plan := &sidecar.AgentWorkPlan{Goal: "Cut the release", Steps: []sidecar.AgentWorkStep{
		{Id: "A", Title: "Changelog", State: sidecar.AgentWorkDoing, Note: "halfway"},
		{Id: "B", Title: "Tag", State: sidecar.AgentWorkTodo, After: []string{"A"}},
	}}
	for range 2 {
		if err := session.KeepProgramWork(t.Context(), program, plan); err != nil {
			t.Fatal(err)
		}
		version := host.programVersion(program)
		work := version.Program.DeclaredWork
		if work == nil || len(work.Steps) != 2 || work.Steps[0].State != sidecar.AgentWorkTodo || work.Steps[0].Note != "" ||
			work.Steps[1].After[0] != "A" || version.Source != sidecar.RecordSourceApprover ||
			version.Replaces == nil || *version.Replaces != first.EntryId || version.Program.Name != first.Program.Name {
			t.Fatalf("the kept version %+v of %+v", version, work)
		}
		// another state of the same graph is the same plan
		plan.Steps[0].State, plan.Steps[0].Note = sidecar.AgentWorkDone, ""
	}
	plan.Steps[1].Title = "Tag with ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
	if err := session.KeepProgramWork(t.Context(), program, plan); !errors.Is(err, sidecar.ErrProgramInvalid) {
		t.Fatalf("a plan holding a secret: %v", err)
	}
	plan.OpenEnded = true
	if err := session.KeepProgramWork(t.Context(), program, plan); err != nil {
		t.Fatal(err)
	}
	if versions := host.versionsOf(program); len(versions) != 2 {
		t.Fatalf("%d versions, not the first and the kept plan's", len(versions))
	}
}
