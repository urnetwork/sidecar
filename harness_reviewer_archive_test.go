//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"testing"
)

// A template's author may not speak for the person installing it.
func TestHarnessReviewArchive(t *testing.T) {
	world := newTestProgramImportWorld(t, nil)
	program := testImportProgram()
	program.Agents[0].Spec.Reviewer = &HarnessReviewer{Model: "auto", On: false}
	sheet := world.review(t, testImportFile(t, program, nil))
	result, err := world.importer.Import(t.Context(), sheet.ReviewId, testImportChoices(), true)
	if err != nil {
		t.Fatal(err)
	}
	if world.store.program(result.ProgramId).hasReviewerChoice() {
		t.Fatal("an imported program changed the member's review choice")
	}
}
