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
	if asks, _, err := sidecar.ConfirmProgramWorkForTest(t.Context(), session, program, testProgramReleasePlan("Tag")); asks || err != nil {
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
	if _, write, err := sidecar.ConfirmProgramWorkForTest(t.Context(), session, program, testProgramReleasePlan("Tag")); !errors.Is(err, sidecar.ErrSidecarActPresence) || write != nil {
		t.Fatalf("a plan the person refused: %v", err)
	}
	accept()
	refused := len(person.Asked())
	asks, write, err := sidecar.ConfirmProgramWorkForTest(t.Context(), session, program, testProgramReleasePlan("Tag"))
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
	if _, write, err := sidecar.ConfirmProgramWorkForTest(t.Context(), session, program, testProgramReleasePlan("Tag")); err != nil || write != nil {
		t.Fatalf("the plan it keeps: %v", err)
	}
	if asked := person.Asked()[refused:]; len(asked) != 1 || asked[0] != sidecar.HarnessSaveProgram {
		t.Fatalf("the person was asked %v", asked)
	}

	// a change of the program since the person's yes stands, and their yes was not for that
	if _, write, err = sidecar.ConfirmProgramWorkForTest(t.Context(), session, program, testProgramReleasePlan("Tag and push")); err != nil {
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

// A plan of two steps, the second titled second.
func testProgramReleasePlan(second string) *sidecar.AgentWorkPlan {
	return &sidecar.AgentWorkPlan{Goal: "Cut the release", Steps: []sidecar.AgentWorkStep{
		{Id: "A", Title: "Changelog", State: sidecar.AgentWorkTodo}, {Id: "B", Title: second, State: sidecar.AgentWorkTodo, After: []string{"A"}},
	}}
}

// In an app nobody is asked, and what a run that settles keeps doesn't cover a change of the program that is saved but not
// yet published: that is published first, and the plan is kept over it. Offline no plan is kept and the change stands, so
// the next Go keeps its plan over it. The record's own push waits on the test's clock, which stands still.
func TestProgramSessionKeepsApprovedWorkOverAnUnpublishedChange(t *testing.T) {
	var device *testRecordDevice
	host := newTestProgramHostOn(t, func(opened *testRecordDevice) { device = opened })
	agent, _ := host.newSession("planner")
	host.prompt(agent, testProgramPersonPid, true, sidecar.HarnessPromptModePrompt, "Cut the release")
	program := *sidecar.HarnessAgentProgramForTest(agent)
	newest := host.programVersion(program)
	session := host.records.HarnessPrograms.(*sidecar.ProgramSession)
	var change sidecar.Id
	for _, test := range []struct {
		// the last step of the plan that the person approved
		step string
		// the program's name once the row's change is saved, and whether the row saves it
		name  string
		saves bool
		down  bool
		// the versions after it, zero where no plan is kept
		versions int
	}{
		{step: "Tag", name: "Releases", saves: true, versions: 3},
		{step: "Tag and push", name: "Weekly releases", saves: true, down: true},
		{step: "Tag, push and tell", name: "Weekly releases", versions: 5},
	} {
		t.Log(test.step)
		device.tap.setDown(test.down)
		if test.saves {
			renamed := *newest.Program
			renamed.Name = test.name
			ref, err := host.store.Put(t.Context(), (&sidecar.ProgramPutArgs{Program: &renamed, Replaces: &newest.EntryId,
				Source: sidecar.RecordSourceApprover, Confirmed: true}).DeclaredForTest())
			if err != nil {
				t.Fatal(err)
			}
			change = ref.EntryId
		}
		if read, err := host.store.Get(t.Context(), program); err == nil && read.EntryId != newest.EntryId || (err != nil) != test.down {
			t.Fatalf("the change is not waiting to be published: %+v, %v", read, err)
		}
		err := session.KeepProgramWork(t.Context(), program, testProgramReleasePlan(test.step))
		if test.versions == 0 {
			if !errors.Is(err, errTestRecordEvsDown) {
				t.Fatalf("a plan kept offline: %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		newest = host.programVersion(program)
		if work := newest.Program.DeclaredWork; newest.Program.Name != test.name || work == nil || work.Steps[1].Title != test.step ||
			newest.Replaces == nil || *newest.Replaces != change {
			t.Fatalf("the newest version %+v, over %v, want it over the change %s", newest.Program, newest.Replaces, change)
		}
		if versions := host.versionsOf(program); len(versions) != test.versions {
			t.Fatalf("%d versions, want %d", len(versions), test.versions)
		}
	}
}
