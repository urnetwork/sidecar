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
	ci := &templateCiEvidence{required: []string{"lint", "suite"}, conclusions: map[string]string{"lint": "success", "suite": "success"}, changedTests: map[string][5]bool{"encoder": {true, true, true, true, true}}, fastDurations: []time.Duration{time.Minute}, fastLimit: 10 * time.Minute, pinsVerified: true, frozen: true, workflowLint: true, weekly: true, coldRun: true}
	evidence := templateFinishEvidence{ci: ci}
	if err := evidence.check("ci-gate", nil, 1); err != nil {
		t.Fatal(err)
	}
	for _, outcome := range []string{"skipped", "", "failed", "cancelled"} {
		ci.conclusions["suite"] = outcome
		if ci.check() == nil {
			t.Fatalf("required job %q admitted", outcome)
		}
	}
	ci.conclusions["suite"] = "success"
	ci.fastDurations = append(ci.fastDurations, 10*time.Minute)
	if ci.check() == nil {
		t.Fatal("p90 at budget")
	}
	ci.fastDurations = ci.fastDurations[:1]
	ci.changedTests["encoder"] = [5]bool{true, true, true, false, true}
	if ci.check() == nil {
		t.Fatal("four out of five")
	}
}

// Reject a high discard rate and never propose a fix for a flaky reproducer.
func TestProgramTemplatePropertiesAndFuzz(t *testing.T) {
	tree := map[string]string{"encoder_test.py": "@example(input)", "testdata/fuzz/Parse/input": "regression"}
	property := templatePropertyEvidence{generated: 100, discarded: 2, seededMutantCaught: true, regression: "encoder_test.py", replays: true}
	crash := templateFuzzEvidence{target: "parser", hits: 4, reproduced: [3]bool{true, false, false}, cpu: 10 * time.Minute, coverageFlatSince: 6 * time.Minute, regression: "testdata/fuzz/Parse/input", replays: true}
	if message, ok := crash.outcome(tree); ok || !strings.Contains(message, "1 of 3, 4 hits") {
		t.Fatal(message)
	}
	evidence := templateFinishEvidence{properties: []templatePropertyEvidence{property}, crashes: []templateFuzzEvidence{crash}}
	if evidence.check("properties", tree, 2) == nil {
		t.Fatal("flaky accepted")
	}
	evidence.crashes[0].reproduced = [3]bool{true, true, true}
	if err := evidence.check("properties", tree, 2); err != nil {
		t.Fatal(err)
	}
	evidence.properties[0].discarded = 10
	if evidence.check("properties", tree, 2) == nil {
		t.Fatal("ten percent discarded")
	}
	evidence.properties[0].discarded = 2
	delete(tree, "testdata/fuzz/Parse/input")
	if evidence.check("properties", tree, 2) == nil {
		t.Fatal("missing repro")
	}
	crash.hits = 0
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
	witness := templateSweepEvidence{removedFlag: true, buildPassed: true, secondSweepClean: true, formatted: true}
	evidence := templateFinishEvidence{deletions: []templateSweepEvidence{witness}}
	if err := evidence.check("dead-code", nil, 1); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*templateSweepEvidence){
		func(e *templateSweepEvidence) { e.removedFlag = false },
		func(e *templateSweepEvidence) { e.externalEntry = true },
		func(e *templateSweepEvidence) { e.public = true; e.apiChecked = true; e.breaking = true },
		func(e *templateSweepEvidence) { e.codemod = true },
		func(e *templateSweepEvidence) { e.secondSweepClean = false },
		func(e *templateSweepEvidence) { e.referenced = true },
	} {
		candidate := witness
		change(&candidate)
		if candidate.check() == nil {
			t.Fatal("unsafe removal")
		}
	}
}
