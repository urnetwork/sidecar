//go:build !js && !ios_extension && !sidecar_http

// The person's edit of a program's instructions (DESIGN-COMPUTE §29.13): over the version they read alone, and with
// nothing else of the program changed.

package sidecar

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// The edit is the person's, takes the version they read and no other, writes one version that differs in one agent's
// text, and says that a schedule needs their approval again.
func TestProgramInstructionsEdit(t *testing.T) {
	ctx := context.Background()
	runs := newTestProgramRunWorld(t, nil, nil)
	world := newTestProgramImportWorld(t, runs.harnessTestWorld)
	sheet := world.review(t, testImportFile(t, testRunProgram(true), nil))
	imported, err := world.importer.Import(ctx, sheet.ReviewId, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	id := imported.ProgramId
	tagged := false
	list := world.list(t, &tagged)
	schedules := []*ProgramListSchedule{}
	list.sources.Schedules = func(ctx context.Context) ([]*ProgramListSchedule, error) { return schedules, ctx.Err() }
	review, err := list.TrustReview(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	change := func(edit func(change *ProgramInstructionsChange)) *ProgramInstructionsChange {
		made := &ProgramInstructionsChange{Version: review.Version, Instructions: "Draft it in two paragraphs.\n"}
		if edit != nil {
			edit(made)
		}
		return made
	}
	refusals := []struct {
		name      string
		change    *ProgramInstructionsChange
		confirmed bool
		tagged    bool
		want      error
	}{
		{name: "unconfirmed", change: change(nil), want: ErrProgramConfirmationRequired},
		{name: "a device that acts for no person", change: change(nil), confirmed: true, tagged: true, want: ErrProgramTaggedSidecar},
		{name: "another version", change: change(func(made *ProgramInstructionsChange) { made.Version = NewId() }), confirmed: true, want: ErrProgramTrustChanged},
		{name: "no version", change: change(func(made *ProgramInstructionsChange) { made.Version = Id{} }), confirmed: true, want: ErrProgramInvalid},
		{name: "an agent it has not", change: change(func(made *ProgramInstructionsChange) { made.Agent = "nobody" }), confirmed: true, want: ErrProgramInvalid},
		{name: "past the bound", change: change(func(made *ProgramInstructionsChange) {
			made.Instructions = strings.Repeat("a", list.settings.InstructionsMaxByteCount+1)
		}), confirmed: true, want: ErrProgramInvalid},
		{name: "bytes that are no text", change: change(func(made *ProgramInstructionsChange) { made.Instructions = "\xff" }), confirmed: true, want: ErrProgramInvalid},
	}
	for _, refusal := range refusals {
		tagged = refusal.tagged
		if result, err := list.SetInstructions(ctx, id, refusal.change, refusal.confirmed); result != nil || !errors.Is(err, refusal.want) {
			t.Fatalf("%s: %+v %v", refusal.name, result, err)
		}
	}
	tagged = false
	before := world.store.program(id).clone()
	same := change(func(made *ProgramInstructionsChange) { made.Instructions = review.Agents[0].Instructions })
	if result, err := list.SetInstructions(ctx, id, same, true); err != nil || result.Changed || result.Version != review.Version {
		t.Fatalf("the same text wrote a version: %+v %v", result, err)
	}

	result, err := list.SetInstructions(ctx, id, change(nil), true)
	if err != nil || !result.Changed || result.Reapprove || result.Version == review.Version || result.ProgramId != id {
		t.Fatalf("the edit answered %+v %v", result, err)
	}
	after := world.store.program(id).clone()
	oldDigest, err := ProgramManifestSha256(before)
	if err != nil {
		t.Fatal(err)
	}
	newDigest, err := ProgramManifestSha256(after)
	if err != nil {
		t.Fatal(err)
	}
	if oldDigest == newDigest {
		t.Fatal("an approval of the old text would still cover the program")
	}
	for i := range after.Agents {
		if spec := &after.Agents[i].Spec; spec.Name == after.Entry {
			if spec.Instructions != "Draft it in two paragraphs.\n" {
				t.Fatalf("the entry agent is told %q", spec.Instructions)
			}
			spec.Instructions = before.Agents[i].Spec.Instructions
		}
	}
	if restored, err := ProgramManifestSha256(after); err != nil || restored != oldDigest || after.Trusted != before.Trusted {
		t.Fatalf("the edit changed more than one agent's text: %v", err)
	}
	if _, err := list.SetInstructions(ctx, id, change(nil), true); !errors.Is(err, ErrProgramTrustChanged) {
		t.Fatalf("a second edit over the version already replaced: %v", err)
	}

	// another agent of a program with a schedule
	other := change(func(made *ProgramInstructionsChange) {
		made.Version, made.Agent, made.Instructions = result.Version, review.Agents[1].Name, ""
	})
	schedules = append(schedules, &ProgramListSchedule{ProgramId: id, State: "active"})
	if result, err := list.SetInstructions(ctx, id, other, true); err != nil || !result.Changed || !result.Reapprove {
		t.Fatalf("the scheduled program's edit answered %+v %v", result, err)
	}
	if now, err := list.TrustReview(ctx, id); err != nil || now.Agents[1].Instructions != "" || now.Agents[0].Instructions != "Draft it in two paragraphs.\n" {
		t.Fatalf("the instructions read %+v %v", now, err)
	}

	// what an import tells its agents is its publisher's
	world.store.versions[id].Program.Kind = ProgramKindImport
	puts, published := world.store.putCount(), change(func(made *ProgramInstructionsChange) { made.Version = world.store.versions[id].EntryId })
	if result, err := list.SetInstructions(ctx, id, published, true); result != nil || !errors.Is(err, ErrProgramInvalid) || world.store.putCount() != puts {
		t.Fatalf("an import's text was edited: %+v %v", result, err)
	}
}
