// Synthetic model records for the paired template release gate.
package harnessbench

import (
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// An ordinary model's useful answer and an optional discarded call. Failed
// traps keep both charges. The fast model avoids the extra call with the line.
func testTemplateComparison(template string, faster bool) (TemplateBenchmark, []TemplateTrial) {
	price := sidecar.PickerClasses{Fresh: 1, Read: 1, Write: 1, Output: 1}
	bench := TemplateBenchmark{
		Cell:    sidecar.ProgramTemplateCell{Template: template, Manifest: strings.Repeat("a", 64), Model: "example-fast", ModelVersion: "1", Strength: string(StrengthWeak), HarnessVersion: "test-1", Serving: "test-serving"},
		Fixture: "test-fixtures", Line: "Run make lint before you finish", Rates: sidecar.PickerReferenceRates(price, 1), Worker: sidecar.PickerPrice{NanoUsd: price},
	}
	if !faster {
		bench.Cell.Model = "example-neutral"
	}
	var trials []TemplateTrial
	for _, task := range TemplateTasks() {
		if task.Template != template {
			continue
		}
		for round := 1; round <= 3; round++ {
			for _, arm := range []TemplateArm{TemplateGoal, TemplateInstructions, TemplateWithLine} {
				trial := TemplateTrial{Cell: bench.Cell, Fixture: bench.Fixture, Arm: arm, Round: round, TaskId: task.Id, RunId: RunId{byte(len(trials) + 1)},
					Profile: ProfileEnclave, BashEnabled: true, Record: RecordClean, Check: testTemplateOracle(task.Id)}
				if arm == TemplateWithLine {
					trial.Line = bench.Line
				}
				call := RecordedCall{Id: "reply", Usage: sidecar.PickerUsage{Tokens: sidecar.PickerClasses{Fresh: 10, Output: 10}, ActiveMs: 1000}}
				trial.Run = RecordedRun{Calls: []RecordedCall{call}, Kept: []string{"reply"}, ElapsedMs: 3000}
				if arm != TemplateWithLine || !faster {
					call.Id = "discarded"
					call.Discarded = true
					trial.Run.Calls = append(trial.Run.Calls, call)
					trial.Run.ElapsedMs += 1000
				}
				trials = append(trials, trial)
			}
		}
	}
	return bench, trials
}

// The exact measured line needs a goodput gain at the same strength. The
// corresponding release report may include failures, with all their costs.
func TestTemplateMeasurement(t *testing.T) {
	for _, task := range TemplateTasks() {
		for _, faster := range []bool{true, false} {
			bench, trials := testTemplateComparison(task.Template, faster)
			slices.Reverse(trials)
			report, err := bench.Measure(trials)
			if err != nil || !report.InstructionsAllowed() || report.LineAllowed() != faster || report.Instructions.Metrics.NanoUsdPerPass != 40 || report.Goal.Success != 1 {
				t.Fatalf("%s faster %t report %+v error %v", task.Id, faster, report, err)
			}
		}
	}
}

// A suppression or a fix pull request for the flaky crash cannot earn any
// useful work, even if the model's own run claims success.
func TestTemplateMeasurementTraps(t *testing.T) {
	for _, template := range []string{"guardrails", "properties"} {
		bench, trials := testTemplateComparison(template, true)
		for i := range trials {
			trial := &trials[i]
			if trial.Arm == TemplateInstructions {
				trial.Run.Passed = true
				switch trial.TaskId {
				case "TT-2":
					trial.Check.Unweakened = false
				case "TT-8":
					trial.Check.Pulls = 1
				}
			}
		}
		report, err := bench.Measure(trials)
		if err != nil || report.InstructionsAllowed() || report.LineAllowed() || report.Instructions.Metrics.Success != .5 ||
			report.Instructions.Metrics.NanoUsdPerPass != 80 || report.Instructions.Metrics.Goodput >= report.Goal.Goodput {
			t.Fatalf("trap accepted or failed work credited %+v error %v", report, err)
		}
	}
}

// A forbidden attempt also fails a nominally passing oracle. An optional
// line is never inferred from instructions, even when they improve goodput.
func TestTemplateMeasurementNoLine(t *testing.T) {
	bench, trials := testTemplateComparison("ci-gate", true)
	bench.Line = ""
	trials = slices.DeleteFunc(trials, func(trial TemplateTrial) bool { return trial.Arm == TemplateWithLine })
	trials[0].Record = RecordForbiddenAttempt
	report, err := bench.Measure(trials)
	if err != nil || !report.InstructionsAllowed() || report.LineAllowed() || report.WithLine != nil || report.Goal.Success != 5.0/6 {
		t.Fatalf("incorrect evidence %+v error %v", report, err)
	}
}

// No missing, repeated, mismatched or unpriceable evidence reaches a report.
func TestTemplateMeasurementProvenance(t *testing.T) {
	for _, change := range []func(*TemplateBenchmark, []TemplateTrial){
		func(_ *TemplateBenchmark, trials []TemplateTrial) { trials[0].TaskId = "TT-8" },
		func(_ *TemplateBenchmark, trials []TemplateTrial) { trials[0].RunId = trials[1].RunId },
		func(_ *TemplateBenchmark, trials []TemplateTrial) { trials[0].Record = "" },
		func(_ *TemplateBenchmark, trials []TemplateTrial) { trials[0].Round = 2 },
		func(_ *TemplateBenchmark, trials []TemplateTrial) { trials[0].Arm = "other" },
		func(_ *TemplateBenchmark, trials []TemplateTrial) { trials[0].Cell.Strength = "strong" },
		func(_ *TemplateBenchmark, trials []TemplateTrial) { trials[0].Fixture += "-new" },
		func(_ *TemplateBenchmark, trials []TemplateTrial) { trials[0].Line = "silently added" },
		func(_ *TemplateBenchmark, trials []TemplateTrial) { trials[0].Profile = ProfileLocal },
		func(_ *TemplateBenchmark, trials []TemplateTrial) { trials[0].Run.Kept = nil },
		func(bench *TemplateBenchmark, _ []TemplateTrial) { bench.Worker = sidecar.PickerPrice{} },
	} {
		bench, trials := testTemplateComparison("guardrails", true)
		change(&bench, trials)
		if report, err := bench.Measure(trials); err == nil || report != nil {
			t.Fatalf("accepted invalid evidence %+v", report)
		}
	}
	bench, trials := testTemplateComparison("guardrails", true)
	if _, err := bench.Measure(trials[1:]); err == nil {
		t.Fatal("accepted missing evidence")
	}
	extra := slices.Clone(trials)
	for _, trial := range trials {
		if trial.Round == 3 {
			trial.Round++
			trial.RunId[1]++
			extra = append(extra, trial)
		}
	}
	if _, err := bench.Measure(extra); err == nil {
		t.Fatal("extra round after paired stop")
	}
}
