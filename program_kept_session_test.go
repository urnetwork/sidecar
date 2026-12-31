//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar_test

// A session's approved work kept as its program's next version.

import (
	"context"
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

// In a browser the person's presence key confirms the plan before the program keeps it, once, however long they take: the
// time that a record's write has ends no question. The version is written later, a no writes none, a plan the program keeps asks nobody, and what they confirmed isn't written over a version saved since.
func TestProgramSessionKeepsApprovedWorkOfABrowser(t *testing.T) {
	host := newTestProgramHost(t)
	agent, _ := host.newSession("planner")
	host.prompt(agent, testProgramPersonPid, true, sidecar.HarnessPromptModePrompt, "Cut the release")
	program := *sidecar.HarnessAgentProgramForTest(agent)
	session := host.records.HarnessPrograms.(*sidecar.ProgramSession)
	planOf := func(second string) *sidecar.AgentWorkPlan {
		return &sidecar.AgentWorkPlan{Goal: "Cut the release", Steps: []sidecar.AgentWorkStep{
			{Id: "A", Title: "Changelog", State: sidecar.AgentWorkTodo}, {Id: "B", Title: second, State: sidecar.AgentWorkTodo, After: []string{"A"}},
		}}
	}
	if asks, _, err := sidecar.ConfirmProgramWorkForTest(t.Context(), session, program, planOf("Tag")); asks || err != nil {
		t.Fatalf("an app asks the person again: %v", err)
	}
	person := sidecar.NewProgramSaverForTest(t, host.store)
	person.OpenWithin(func(ctx context.Context) {
		if end, ok := ctx.Deadline(); ok {
			t.Errorf("the question ends at %v with the write", end)
		}
	})
	first := host.programVersion(program)
	accept := person.Refuse()
	if _, write, err := sidecar.ConfirmProgramWorkForTest(t.Context(), session, program, planOf("Tag")); !errors.Is(err, sidecar.ErrSidecarActPresence) || write != nil {
		t.Fatalf("a plan the person refused: %v", err)
	}
	accept()
	refused := len(person.Asked())
	asks, write, err := sidecar.ConfirmProgramWorkForTest(t.Context(), session, program, planOf("Tag"))
	if !asks || err != nil || write == nil {
		t.Fatalf("asked %t: %v", asks, err)
	}
	if version := host.programVersion(program); version.EntryId != first.EntryId {
		t.Fatal("the version is written before the run settled")
	}
	if err := write(t.Context()); err != nil {
		t.Fatal(err)
	}
	kept := host.programVersion(program)
	if work := kept.Program.DeclaredWork; work == nil || len(work.Steps) != 2 || work.Steps[1].Title != "Tag" || *kept.Replaces != first.EntryId {
		t.Fatalf("the kept version %+v", kept)
	}
	if _, write, err := sidecar.ConfirmProgramWorkForTest(t.Context(), session, program, planOf("Tag")); err != nil || write != nil {
		t.Fatalf("the plan it keeps: %v", err)
	}
	if asked := person.Asked()[refused:]; len(asked) != 1 || asked[0] != sidecar.HarnessSaveProgram {
		t.Fatalf("the person was asked %v", asked)
	}

	// a change of the program since the person's yes stands, and their yes was not for that
	if _, write, err = sidecar.ConfirmProgramWorkForTest(t.Context(), session, program, planOf("Tag and push")); err != nil {
		t.Fatal(err)
	}
	renamed := *kept.Program
	renamed.Name = "Releases"
	args := &sidecar.ProgramPutArgs{Program: &renamed, Replaces: &kept.EntryId, Source: sidecar.RecordSourceApprover, Confirmed: true}
	if _, err := host.store.Put(t.Context(), args.DeclaredForTest()); err != nil {
		t.Fatal(err)
	}
	if err := write(t.Context()); !errors.Is(err, sidecar.ErrProgramVersionConflict) {
		t.Fatalf("over a version saved since: %v", err)
	}
	if version := host.programVersion(program); version.Program.Name != "Releases" || version.Program.DeclaredWork.Steps[1].Title != "Tag" {
		t.Fatalf("the newest version %+v", version.Program)
	}
}
