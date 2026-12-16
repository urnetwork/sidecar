//go:build !ios_extension && !sidecar_http

package sidecar_test

import (
	"reflect"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A copy of plan that shares nothing with it.
func testCloneDeclaredWork(plan *sidecar.AgentWorkPlan) *sidecar.AgentWorkPlan {
	if plan == nil {
		return nil
	}
	cloned := *plan
	cloned.Steps = slices.Clone(plan.Steps)
	for i, step := range cloned.Steps {
		if step.Count != nil {
			count := *step.Count
			cloned.Steps[i].Count = &count
		}
	}
	return &cloned
}

// A declared starting plan is part of what a standing approval covers (PROGRAM-PROGRESS.md, the owner's binding of
// the declaration to QD-1514's manifest): the next scheduled run of an approved program whose declaration was then
// changed, restored or removed pauses until a fresh approval, whose review names the manifest with the new
// declaration. The same plan restated through a state's alias is the same declaration and keeps the approval.
func TestProgramDeclaredWorkChangePausesNextRun(t *testing.T) {
	ctx := t.Context()
	world := newTestStandingWorld(t)
	declared := world.edit(func(program *sidecar.Program) {
		program.DeclaredWork = &sidecar.AgentWorkPlan{Goal: "Review the example", Steps: []sidecar.AgentWorkStep{
			{Id: "read", Title: "Read the example", State: "in_progress"},
			{Id: "notes", Title: "Write the notes", State: sidecar.AgentWorkTodo,
				Count: &sidecar.AgentWorkCount{Done: 0, Total: 3, Unit: "notes"}},
		}}
	})
	approved := testCloneDeclaredWork(world.program.DeclaredWork)
	review := world.review(world.request())
	if review.Approval.Schedule.ProgramEntryId != declared.EntryId ||
		review.Approval.Schedule.ManifestSha256 != testStandingManifest(t, world.program) {
		t.Fatalf("the approval does not name the declared version and its manifest: %+v", review.Approval.Schedule)
	}
	withoutWork := *world.program
	withoutWork.DeclaredWork = nil
	if testStandingManifest(t, &withoutWork) == review.Approval.Schedule.ManifestSha256 {
		t.Fatal("the declaration is outside the approved manifest")
	}
	approvalId := world.gate.approvalId
	world.approve(review)
	_, schedule := world.schedule(review.Approval.Schedule.ScheduleId)
	start, err := world.standing.Check(ctx, approvalId, review.Action.Bytes, schedule)
	if err != nil || start.Verdict != sidecar.ProgramStandingProceed || start.Version.EntryId != declared.EntryId {
		t.Fatalf("the run's start before the change: %+v, %v", start, err)
	}
	// the version a run starts from carries the declaration in its normalized form
	want := testCloneDeclaredWork(approved)
	want.Steps[0].State = sidecar.AgentWorkDoing
	if !reflect.DeepEqual(start.Version.Program.DeclaredWork, want) {
		t.Fatalf("the started version's declaration: %+v", start.Version.Program.DeclaredWork)
	}

	// the same plan in other words: a state's alias
	restated := world.edit(func(program *sidecar.Program) {
		plan := testCloneDeclaredWork(program.DeclaredWork)
		plan.Steps[1].State = "pending"
		program.DeclaredWork = plan
	})
	start, err = world.standing.Check(ctx, approvalId, review.Action.Bytes, schedule)
	if err != nil || start.Verdict != sidecar.ProgramStandingProceed || start.Version.EntryId != restated.EntryId {
		t.Fatalf("the run's start after restating the plan: %+v, %v", start, err)
	}

	// a changed step title
	changed := world.edit(func(program *sidecar.Program) {
		plan := testCloneDeclaredWork(program.DeclaredWork)
		plan.Steps[1].Title = "Write and send the notes"
		program.DeclaredWork = plan
	})
	start, err = world.standing.Check(ctx, approvalId, review.Action.Bytes, schedule)
	if err != nil || start.Verdict != sidecar.ProgramStandingChanged || start.Version.EntryId != changed.EntryId {
		t.Fatalf("the run's start after the plan changed: %+v, %v", start, err)
	}
	rereview, err := world.standing.Rereview(ctx, review.Action.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if rereview.Approval.Schedule.ManifestSha256 != testStandingManifest(t, world.program) ||
		rereview.Approval.Schedule.ProgramEntryId != changed.EntryId ||
		rereview.Approval.Schedule.ScheduleId != review.Approval.Schedule.ScheduleId {
		t.Errorf("the fresh approval's review: %+v", rereview.Approval.Schedule)
	}

	// restoring the approved plan leaves the change in the history, and removing it is a change of its own
	world.edit(func(program *sidecar.Program) { program.DeclaredWork = testCloneDeclaredWork(approved) })
	if testStandingManifest(t, world.program) != review.Approval.Schedule.ManifestSha256 {
		t.Fatal("the restored plan has another manifest")
	}
	if start, err := world.standing.Check(ctx, approvalId, review.Action.Bytes, schedule); err != nil ||
		start.Verdict != sidecar.ProgramStandingChanged {
		t.Errorf("the run's start after restoring the plan: %+v, %v", start, err)
	}
	removed := world.edit(func(program *sidecar.Program) { program.DeclaredWork = nil })
	if start, err := world.standing.Check(ctx, approvalId, review.Action.Bytes, schedule); err != nil ||
		start.Verdict != sidecar.ProgramStandingChanged || start.Version.EntryId != removed.EntryId ||
		start.Version.Program.DeclaredWork != nil {
		t.Errorf("the run's start after removing the plan: %+v, %v", start, err)
	}
}
