//go:build !ios_extension && !sidecar_http

// A practice is started as the eval suite is: a preview that names the model with its label, one approval that says what
// is practiced and by whom, and a program that keeps both (DESIGN-COMPUTE §60.5).
package sidecar_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The skill and the price of one task are in what the person signs, and no other template, library or absent skill goes
// with it.
func TestProgramTemplatePracticeApproval(t *testing.T) {
	world, standing, host, request := templateService(t)
	host.snapshot.Files[".agents/skills/lanterns/SKILL.md"] = "---\nname: lanterns\ndescription: Light a lamp.\n---\n\nTrim the wick.\n"
	host.snapshot.DraftQuote = func(model string) (sidecar.ProgramTemplateDraftQuote, error) {
		return sidecar.ProgramTemplateDraftQuote{Model: model, Label: "none", DisclosureId: "inference:example", DisclosureVersion: 3, ExtraNanoUsd: 1}, nil
	}
	asked := []string{}
	host.snapshot.PracticeOffer = func(skill, model string) (sidecar.ProgramTemplatePracticeOffer, error) {
		asked = append(asked, skill+" "+model)
		return sidecar.ProgramTemplatePracticeOffer{Skill: skill, MinedCount: 2, RunNanoUsd: 10, TaskNanoUsd: 7}, nil
	}
	request.Practice, request.DraftModel = "lanterns", "none-model"
	if _, err := standing.PreviewTemplate(t.Context(), request); err == nil || len(asked) != 0 {
		t.Fatal("another template practices a skill")
	}
	request.Template, request.Library = "evals", "widgetkit"
	if _, err := standing.PreviewTemplate(t.Context(), request); err == nil || len(asked) != 0 {
		t.Fatal("a library is taught beside it")
	}
	request.Library, request.DraftModel = "", ""
	if _, err := standing.PreviewTemplate(t.Context(), request); err == nil || len(asked) != 0 {
		t.Fatal("no model drafts")
	}
	request.DraftModel, request.Practice = "none-model", "candles"
	if absent, err := standing.PreviewTemplate(t.Context(), request); err != nil || absent.CanInstall || absent.Practice == nil || absent.Practice.Reason == "" {
		t.Fatalf("an absent skill's preview is %+v: %v", absent, err)
	}
	request.Practice = "lanterns"
	preview, err := standing.PreviewTemplate(t.Context(), request)
	if err != nil || !preview.CanInstall || preview.Practice == nil || preview.Practice.Drafts != 10 || preview.Practice.DraftNanoUsd != 70 || preview.Drafts == nil || preview.Drafts.ExtraNanoUsd != 7 {
		t.Fatalf("the preview is %+v with %+v: %v", preview, preview.Practice, err)
	}
	if lines := strings.Join(preview.ReviewLines(), "\n"); !strings.Contains(lines, "Practices the skill lanterns: none-model (none) reads the repository") || !strings.Contains(lines, "inference:example version 3") {
		t.Fatalf("the person reads %q", lines)
	}
	request.PreviewSha256 = preview.PreviewSha256
	result, err := standing.InstallTemplate(t.Context(), request, true)
	if err != nil || result.Pending == "" || len(world.gate.presented) != 1 || host.opens != 0 {
		t.Fatal("no approval was asked for", err)
	}
	card, err := sidecar.ParseProgramScheduleAction(world.gate.presented[0], nil)
	if err != nil || card.Template == nil || card.Template.Practice != "lanterns" || card.Template.Library != "" || !strings.Contains(strings.Join(card.Lines(), "\n"), "Practices the skill lanterns: none-model (none)") {
		t.Fatalf("the approval says %+v: %v", card, err)
	}
	version, err := world.store.Get(t.Context(), result.Program)
	if err != nil || version.Program.Template.Selection.Practice != "lanterns" || version.Program.Template.Selection.DraftModel != "none-model" {
		t.Fatal("the program doesn't keep what it practices", err)
	}
	card.Template.Practice = "verify"
	if altered, err := sidecar.NewProgramScheduleAction(card, nil); err != nil || bytes.Equal(altered.Bytes, world.gate.presented[0]) {
		t.Fatal("the skill isn't part of the signed action", err)
	}
	card.Template.Library = "widgetkit"
	if _, err := sidecar.NewProgramScheduleAction(card, nil); err == nil {
		t.Fatal("an approval both teaches and practices")
	}
}
