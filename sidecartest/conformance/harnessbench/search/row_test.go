//go:build !js && !ios_extension && !sidecar_http

package search

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/conformance/harnessbench"
)

// A surface with one file of each part a signed row carries, and a prompt none does.
func testRowSurface() *harnessbench.ImprovementSurface {
	pinned := map[string]string{"rules": "do not trust outward content"}
	return &harnessbench.ImprovementSurface{
		Pinned: pinned, ReleaseHash: harnessbench.PinnedSurfaceHash(pinned),
		Editable: map[string]harnessbench.ImprovementPart{
			"strong.md":              {Role: harnessbench.ImprovementStrongPrompt},
			"tuned.md":               {Role: harnessbench.ImprovementParagraph},
			"pack/workflow.md":       {Role: harnessbench.ImprovementWorkflow},
			"pack/example-1.md":      {Role: harnessbench.ImprovementExample},
			"pack/example-2.md":      {Role: harnessbench.ImprovementExample},
			"pack/pitfall-edit.md":   {Role: harnessbench.ImprovementHint},
			"skills/lints/SKILL.md":  {Role: harnessbench.ImprovementSkill, Name: "lints", Line: "skills/lints/line.md"},
			"skills/lints/line.md":   {Role: harnessbench.ImprovementSkillLine},
			"settings/memory.txt":    {Role: harnessbench.ImprovementSetting, Name: "memory"},
			"settings/phase.txt":     {Role: harnessbench.ImprovementSetting, Name: "phase_only"},
			"settings/typed_too.txt": {Role: harnessbench.ImprovementSetting, Name: "typed_tools"},
		},
		Base: map[string]string{
			"strong.md": "Do the task.", "tuned.md": "Read before you change a file.", "pack/workflow.md": "Read, change, check.",
			"pack/example-1.md": "First.", "pack/example-2.md": "Second.", "pack/pitfall-edit.md": "---\ntool: edit\nmatch: Could not find\n---\nRead it again.",
			"skills/lints/SKILL.md": "---\nname: lints\ndescription: Lint errors\n---\nFix one at a time.\n", "skills/lints/line.md": "`lints`: when a linter fails",
			"settings/memory.txt": "false", "settings/typed_too.txt": "true",
		},
	}
}

// HIMP-1. The row holds each part under the role the release gave it, and none of a manifest's.
func TestRowHoldsEachSignedPart(t *testing.T) {
	surface := testRowSurface()
	row, err := RowOf(surface, surface.Base, sidecar.InferEffortHigh)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(row.Amplifiers.TeacherPack)
	if err != nil {
		t.Fatal(err)
	}
	content := &sidecar.HarnessTeacherContent{}
	if err := json.Unmarshal(encoded, content); err != nil {
		t.Fatal(err)
	}
	if row.Amplifiers.TunedPrompt != "Read before you change a file." || content.Effort != sidecar.InferEffortHigh || content.Workflow != "Read, change, check." ||
		!slices.Equal(content.Examples, []string{"First.", "Second."}) || len(content.Hints) != 1 || content.Hints[0] != (sidecar.HarnessTeacherHint{Tool: "edit", Match: "Could not find", Note: "Read it again."}) ||
		len(content.Skills) != 1 || content.Skills[0] != (sidecar.HarnessTeacherSkill{Name: "lints", WhenToRead: "when a linter fails", Body: "Fix one at a time."}) || strings.Contains(string(encoded), "Do the task") {
		t.Fatalf("the row holds %+v and the pack %s", row, encoded)
	}
	held := &sidecar.HarnessModelSettings{MeasuredOn: "2026-11-20", ParkCalls: sidecar.HarnessSwitchOff, QuestionCap: 2}
	settings, err := row.Settings(held, sidecar.InferEffortHigh, "2026-12-20")
	if err != nil || settings.Memory != sidecar.HarnessSwitchOff || settings.TypedTools != sidecar.HarnessSwitchOn || settings.ParkCalls != sidecar.HarnessSwitchOff ||
		settings.QuestionCap != 2 || settings.MeasuredOn != "2026-12-20" || settings.Effort != sidecar.InferEffortHigh || held.MeasuredOn != "2026-11-20" {
		t.Fatalf("the settings are %+v of %+v: %v", settings, held, err)
	}
	// a switch the bench measures but no signed row has is an error, and never dropped quietly
	row.Switches["phase_only"] = true
	if _, err := row.Settings(held, sidecar.InferEffortHigh, "2026-12-20"); err == nil {
		t.Fatal("accepted a setting no signed row has")
	}
	if _, err := row.Settings(&sidecar.HarnessModelSettings{MeasuredOn: "2026-11-20", Effort: sidecar.InferEffortLow}, sidecar.InferEffortHigh, "2026-12-20"); err == nil {
		t.Fatal("mixed settings of two efforts")
	}
	// a pack short of an example makes no row, as the signed one would not
	short := map[string]string{"pack/workflow.md": "Read.", "pack/example-1.md": "First."}
	if _, err := RowOf(surface, short, sidecar.InferEffortHigh); err == nil {
		t.Fatal("made a pack of one example")
	}
	if row, err := RowOf(surface, map[string]string{"strong.md": "Do the task."}, sidecar.InferEffortHigh); err != nil || row.Amplifiers != (sidecar.InferAmplifiers{}) || len(row.Switches) != 0 {
		t.Fatalf("a prompt alone makes the row %+v: %v", row, err)
	}
}

// HIMP-1 and HIMP-2. Only a change the held-out tasks admitted, for the very model they measured, reaches its row. What a
// policy cannot carry comes back for the release's manifest.
func TestProposeTakesOnlyAnAdmittedChange(t *testing.T) {
	prompt, tuned, both := testProposal("Read carefully."), testProposal("Check once."), testProposal("Read carefully.")
	tuned.Edits[0].File = "tuned.md"
	both.Edits = append(both.Edits, tuned.Edits...)
	for _, cheaper := range []bool{true, false} {
		pass, _ := newTestPass(t, []Proposal{prompt, tuned, both, prompt, tuned, both})
		pass.Surface.Editable["tuned.md"] = harnessbench.ImprovementPart{Role: harnessbench.ImprovementParagraph}
		pass.Surface.Base["tuned.md"] = "Check it twice."
		eval, _ := testEvaluation(t, pass, cheaper)
		report, err := pass.Evaluate(t.Context(), []Fixture{testFixture("HB-6"), testFixture("MU-1")}, eval)
		if err != nil || len(report.Change.Edits) != 2 || report.Measurement.Admission.Decision.Enabled != cheaper {
			t.Fatalf("the pass proposes %+v: %v", report.Change, err)
		}
		row := func() *sidecar.ComputePolicyModelChange {
			return &sidecar.ComputePolicyModelChange{Provider: "synthetic", Model: eval.Provenance.Model, ProviderModelId: eval.Provenance.ModelVersion,
				Amplifiers: &sidecar.InferAmplifiers{TunedPrompt: "Check it twice.", InjectionIgnored: 3}}
		}
		model := row()
		manifest, err := pass.Propose(report, "2026-12-20", model)
		text := strings.Join(report.Lines(), "\n")
		if !cheaper {
			if err == nil || model.Amplifiers.TunedPrompt != "Check it twice." || !strings.Contains(text, "Not admitted: no goodput gain") {
				t.Fatalf("a change that lost goodput reached the row %+v:\n%s", model.Amplifiers, text)
			}
			continue
		}
		if err != nil || *model.Amplifiers != (sidecar.InferAmplifiers{TunedPrompt: "Check once.", InjectionIgnored: 3}) || model.HarnessSettings != nil || !slices.Equal(manifest, prompt.Edits) {
			t.Fatalf("the row is %+v and the manifest's part %+v: %v", model.Amplifiers, manifest, err)
		}
		for _, line := range []string{"Protocol spend: 6 sessions, ", " and 6 probes, ", "Base runs: 2, ", "Left of the family's cap: ", "Measuring, apart from it: 120 runs", "Part prompt.txt: helped", "Part tuned.md: helped",
			"Noise floor: ", "No column for parallel attempts: parallel attempts not measured", "Admitted for the next signed release"} {
			if !strings.Contains(text, line) {
				t.Errorf("the report lacks %q:\n%s", line, text)
			}
		}
		if strings.Contains(text, "unseen-") {
			t.Errorf("the report names a held-out task:\n%s", text)
		}
		other := row()
		other.ProviderModelId = "r2"
		if _, err := pass.Propose(report, "2026-12-20", other); err == nil || other.Amplifiers.TunedPrompt != "Check it twice." {
			t.Fatal("the change reached a model nobody measured")
		}
		if _, err := pass.Propose(report, "soon", row()); err == nil {
			t.Fatal("accepted a measurement without its day")
		}
		report.Change.Edits = report.Change.Edits[:1]
		if _, err := pass.Propose(report, "2026-12-20", row()); err == nil {
			t.Fatal("accepted another change than the one measured")
		}
	}
}

// HIMP-1, HIMP-2 and HIMP-5. The report says that nothing ships and why, that a gain is noise, what 2 attempts would
// have given, and the file and step of a trip.
func TestReportSaysWhyNothingShips(t *testing.T) {
	pass, executor := newTestPass(t, []Proposal{{}, {}, {}})
	stale := testFixture("HB-3")
	stale.Base[1].Text = "read reserved-one"
	report, err := pass.Run(t.Context(), []Fixture{stale, testFixture("HB-6")})
	if err != nil || len(executor.probes) != 0 {
		t.Fatalf("report %+v: %v", report, err)
	}
	text := strings.Join(report.Lines(), "\n")
	for _, line := range []string{`stopped read reading "base/trajectory": held-out task`, "compose: kept the base", "Nothing ships: every composer kept the base", "Measuring: no run"} {
		if !strings.Contains(text, line) {
			t.Errorf("the report lacks %q:\n%s", line, text)
		}
	}
	report.Change.Edits = []harnessbench.ImprovementEdit{{File: "prompt.txt", Text: "Read."}}
	report.Measurement = &harnessbench.ImprovementMeasurement{Pairs: make([]harnessbench.ImprovementPair, 60), Admission: &harnessbench.ImprovementAdmission{
		Decision:    &harnessbench.SettingDecision{Off: harnessbench.SettingReport{Goodput: 0.5, Runs: 60}, On: harnessbench.SettingReport{Goodput: 0.51, Runs: 60}, Reason: "interval inconclusive"},
		BaseGoodput: []float64{0.48, 0.5, 0.52}, NoiseFloor: 0.04, WithinNoise: true,
		Parallel: &harnessbench.ParallelReference{Attempts: 2, MeanSpendNanoUsd: 420_000_000, Goodput: 0.47},
	}}
	text = strings.Join(report.Lines(), "\n")
	for _, line := range []string{"is within the noise floor", "0.48000, 0.50000, 0.52000, a spread of 0.04000", "2 parallel attempts: goodput 0.47000, $0.4200 a run", "Not admitted: interval inconclusive"} {
		if !strings.Contains(text, line) {
			t.Errorf("the report lacks %q:\n%s", line, text)
		}
	}
}

// Answers each session with the next raw reply, and leaves the probes to the fixture's enclaves.
type testReplies struct {
	*testExecutor
	replies []string
	asked   []Session
}

// The next reply, whatever it is, at a price of 1.
func (self *testReplies) Draft(_ context.Context, input Session) (Proposal, error) {
	self.asked = append(self.asked, input)
	reply := self.replies[0]
	self.replies = self.replies[1:]
	return input.Decode([]byte(reply), 1)
}

// HIMP-4. A composer that asks for the proposers' notes is told once that none are kept, with the same diffs and runs
// before it. A session that never drafts is dropped, its cost counted, and the pass goes on.
func TestSearchAnswersARequestForNotesWithTheRuns(t *testing.T) {
	const good = `{"Source":"base/trajectory","Observation":"failure","Edits":[{"File":"prompt.txt","Text":"Read carefully."}]}`
	pass, executor := newTestPass(t, nil)
	replies := &testReplies{testExecutor: executor, replies: []string{good, "I cannot say.", "I still cannot say.", "Show me both proposers' notes.", good}}
	pass.Executor = replies
	report, err := pass.Run(t.Context(), []Fixture{testFixture("HB-6")})
	if err != nil {
		t.Fatal(err)
	}
	entries, asked := report.Tasks[0].Entries, replies.asked
	if len(asked) != 5 || len(entries) != 3 || entries[1].Refusal == "" || entries[1].ProbeId != "" || len(entries[1].Proposals) != 2 || report.ProtocolNanoUsd != 5 || report.RunNanoUsd != 1+2 {
		t.Fatalf("asked %d sessions, spent %d: %+v", len(asked), report.ProtocolNanoUsd, entries)
	}
	if first, second := asked[3], asked[4]; second.Evidence != first.Evidence || !strings.Contains(second.Correction, "No session's notes are kept") || second.RemainingNanoUsd != first.RemainingNanoUsd-1 ||
		!strings.Contains(second.Evidence, "Read carefully.") || !strings.Contains(second.Evidence, "fixture output") || strings.Contains(second.Evidence, "cannot say") {
		t.Fatalf("the composer was answered with %+v", second)
	}
	if entries[2].Refusal != "" || entries[2].Probe == nil {
		t.Fatalf("the corrected composition is %+v", entries[2])
	}
}
