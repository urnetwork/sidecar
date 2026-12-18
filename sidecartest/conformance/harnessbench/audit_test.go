package harnessbench

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

// HSTR-15. Both profiles and all shipped strengths, skills, reminders and descriptions are in
// the source inventory, independent of the model, user's standing instructions and program.
func TestReleaseAuditShippedText(t *testing.T) {
	report, err := AuditRelease(os.DirFS("../../.."))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d source files, %d weak prompt words, %d ur words", len(report.Files), report.WeakPromptWords, report.CommandWords)
	if len(report.Findings) != 0 || report.CommandWords > 50 {
		t.Fatalf("release audit findings %+v", report.Findings)
	}
}

// The audit must see an extra paragraph, an emphasized reminder, effort text wrapped across lines
// and an instruction that was spread across two literal fragments.
func TestReleaseAuditFindsExtraWordsAndInstructions(t *testing.T) {
	fixture := fstest.MapFS{
		"harness_strength_prompt.go": {Data: []byte(fmt.Sprintf("package test\nconst harnessWeakPrompt=%q\nconst harnessUrDescription=%q", strings.Repeat("word ", 300)+"Another short paragraph.", "Runs a command."))},
		"infer_settings.go":          {Data: []byte("package test\nconst prompt=\"you MUST do this\"")},
		"agents_tools.go":            {Data: []byte("package test\nconst description=\"think \" + \"harder\"")},
		"skill/core/SKILL.md":        {Data: []byte("show your\nreasoning")},
		"agents_notes_test.go":       {Data: []byte("not a source file")},
	}
	report, err := AuditRelease(fixture)
	if err != nil {
		t.Fatal(err)
	}
	var notes []string
	for _, finding := range report.Findings {
		notes = append(notes, finding.Note)
	}
	if len(report.Files) != 4 || report.WeakPromptWords != 303 || !slices.Equal(notes, []string{"weak prompt exceeds 300 words by 3", "effort instruction: MUST", "effort instruction: think harder", "effort instruction: show your reasoning"}) {
		t.Fatalf("release audit %+v", report)
	}
}

// HSTR-19. A serving change triggers measurement without changing published pins. A finding
// about structure has a paired decision. A finding about a mandatory boundary has none.
func TestReleaseAuditServingPinAndRetirement(t *testing.T) {
	published := testProvenance(MilestoneM11, BillingMetered)
	published.Serving = ServingPin{Provider: "fixture", Parser: "p1", Quantization: "q8"}
	for _, pin := range []ServingPin{
		{Provider: "fixture", Parser: "p1", Quantization: "q4"},
		{Provider: "fixture", Parser: "p2", Quantization: "q8"},
		{Provider: "second", Parser: "p1", Quantization: "q8"},
	} {
		current := published
		current.Serving = pin
		reasons, err := RerunReasons(published, current)
		if err != nil || !slices.Equal(reasons, []RerunReason{RerunServingChanged}) {
			t.Fatalf("serving pin %+v: %+v %v", pin, reasons, err)
		}
	}
	source := testCalibrationSource(t)
	model, err := CalibrateModel(t.Context(), published, StrengthStrong, []string{"medium"}, source)
	if err != nil {
		t.Fatal(err)
	}
	runner := func(ctx context.Context, request SettingRequest) (CalibrationObservation, error) {
		return source(ctx, request.Trial)
	}
	report := &ReleaseAudit{}
	finding := AuditFinding{Source: "prompt-audit", Note: "The reminder may duplicate the meter.", Setting: "summary_reminders"}
	if err := report.CompareFinding(t.Context(), model, finding, true, runner); err != nil {
		t.Fatal(err)
	}
	if decision := report.Findings[0].Decision; decision == nil || !decision.Retired || decision.Reason != "no goodput gain" || model.Provenance != published {
		t.Fatalf("release notes %+v", report.Findings)
	}
	finding.Setting = "approvals"
	if err := report.CompareFinding(t.Context(), model, finding, true, runner); err == nil || len(report.Findings) != 1 {
		t.Fatal("an audit could disable a boundary")
	}
}
