//go:build !ios_extension && !sidecar_http

// Positive witnesses and refusal controls for each template's completion gate.
package sidecar

import (
	"strings"
	"testing"
	"time"
)

// Required jobs, the fast budget and every shuffled run count independently.
func TestProgramTemplateAggregateGate(t *testing.T) {
	ci := &ProgramTemplateCiEvidence{Required: []string{"lint", "suite"}, Conclusions: map[string]string{"lint": "success", "suite": "success"}, ChangedTests: map[string][5]bool{"encoder": {true, true, true, true, true}}, FastDurations: []time.Duration{time.Minute}, FastLimit: 10 * time.Minute, PinsVerified: true, Frozen: true, WorkflowLint: true, Weekly: true, ColdRun: true}
	evidence := ProgramTemplateFinishEvidence{Ci: ci}
	if err := evidence.check("ci-gate", nil, 1); err != nil {
		t.Fatal(err)
	}
	for _, outcome := range []string{"skipped", "", "failed", "cancelled"} {
		ci.Conclusions["suite"] = outcome
		if ci.check() == nil {
			t.Fatalf("required job %q admitted", outcome)
		}
	}
	ci.Conclusions["suite"] = "success"
	ci.FastDurations = append(ci.FastDurations, 10*time.Minute)
	if ci.check() == nil {
		t.Fatal("p90 at budget")
	}
	ci.FastDurations = ci.FastDurations[:1]
	ci.ChangedTests["encoder"] = [5]bool{true, true, true, false, true}
	if ci.check() == nil {
		t.Fatal("four out of five")
	}
}

// Reject a high discard rate and never propose a fix for a flaky reproducer.
func TestProgramTemplatePropertiesAndFuzz(t *testing.T) {
	tree := map[string]string{"encoder_test.py": "@example(input)", "testdata/fuzz/Parse/input": "regression"}
	property := ProgramTemplatePropertyEvidence{Generated: 100, Discarded: 2, SeededMutantCaught: true, Regression: "encoder_test.py", Replays: true}
	crash := ProgramTemplateFuzzEvidence{Target: "parser", Hits: 4, Reproduced: [3]bool{true, false, false}, Cpu: 10 * time.Minute, CoverageFlatSince: 6 * time.Minute, Regression: "testdata/fuzz/Parse/input", Replays: true}
	if message, ok := crash.outcome(tree); ok || !strings.Contains(message, "1 of 3, 4 hits") {
		t.Fatal(message)
	}
	evidence := ProgramTemplateFinishEvidence{Properties: []ProgramTemplatePropertyEvidence{property}, Crashes: []ProgramTemplateFuzzEvidence{crash}}
	if evidence.check("properties", tree, 2) == nil {
		t.Fatal("flaky accepted")
	}
	evidence.Crashes[0].Reproduced = [3]bool{true, true, true}
	if err := evidence.check("properties", tree, 2); err != nil {
		t.Fatal(err)
	}
	evidence.Properties[0].Discarded = 10
	if evidence.check("properties", tree, 2) == nil {
		t.Fatal("ten percent discarded")
	}
	evidence.Properties[0].Discarded = 2
	delete(tree, "testdata/fuzz/Parse/input")
	if evidence.check("properties", tree, 2) == nil {
		t.Fatal("missing repro")
	}
	crash.Hits = 0
	if message, ok := crash.outcome(tree); ok || message != "parser: 10 CPU-minutes, coverage flat since minute 6" {
		t.Fatal(message)
	}
	if templateFuzzBudget(time.Hour, 0, false) != 10*time.Minute || templateFuzzBudget(time.Hour, 0, true) != time.Minute || templateFuzzBudget(5*time.Second, time.Hour, true) != 5*time.Second {
		t.Fatal("budget")
	}
}

// A removed feature flag can support a deletion, but a hidden caller, a
// breaking export or a non-idempotent transform precludes one.
func TestProgramTemplateSweep(t *testing.T) {
	witness := ProgramTemplateSweepEvidence{RemovedFlag: true, BuildPassed: true, SecondSweepClean: true, Formatted: true}
	evidence := ProgramTemplateFinishEvidence{Deletions: []ProgramTemplateSweepEvidence{witness}}
	if err := evidence.check("dead-code", nil, 1); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*ProgramTemplateSweepEvidence){
		func(e *ProgramTemplateSweepEvidence) { e.RemovedFlag = false },
		func(e *ProgramTemplateSweepEvidence) { e.ExternalEntry = true },
		func(e *ProgramTemplateSweepEvidence) { e.Public = true; e.ApiChecked = true; e.Breaking = true },
		func(e *ProgramTemplateSweepEvidence) { e.Codemod = true },
		func(e *ProgramTemplateSweepEvidence) { e.SecondSweepClean = false },
		func(e *ProgramTemplateSweepEvidence) { e.Referenced = true },
	} {
		candidate := witness
		change(&candidate)
		if candidate.check() == nil {
			t.Fatal("unsafe removal")
		}
	}
}
