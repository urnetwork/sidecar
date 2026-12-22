//go:build !ios_extension

// Local synthetic measurements exercise exact release matching and refusal
// of missing, ambiguous, stale and losing comparisons.
package sidecar

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
)

// Model, serving, harness, strength and release all participate in lookup.
func TestProgramTemplateMeasurement(t *testing.T) {
	cell := ProgramTemplateCell{Template: "guardrails", Manifest: strings.Repeat("d", 64), Model: "test-model", ModelVersion: "v1", Strength: "strong", HarnessVersion: "v2", Serving: "test-serving"}
	metrics := PickerMetrics{Goodput: .5, Behavioral: .5, Success: 1, NanoUsd: 120, NanoUsdPerPass: 20, MinutesPerPass: 1}
	row := ProgramTemplateMeasurement{Cell: cell, Fixture: "scripted", Rounds: 3, Goal: metrics, Instructions: ProgramTemplateArm{Metrics: metrics}, Line: "Run make lint before you finish", WithLine: &ProgramTemplateArm{Metrics: metrics}}
	row.WithLine.Metrics.Goodput = .6
	encode := func(rows ...ProgramTemplateMeasurement) []byte {
		encoded, err := json.Marshal(rows)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	if cell.Measurement() != nil || cell.measurement([]byte("[]")) != nil || cell.measurement([]byte("bad")) != nil || cell.measurement(encode(row, row)) != nil {
		t.Fatal("unmeasured or ambiguous cell produced results")
	}
	report := cell.measurement(encode(row))
	if report == nil || !report.InstructionsAllowed() || !report.LineAllowed() {
		t.Fatal("measured gain refused")
	}
	for _, change := range []func(*ProgramTemplateCell){
		func(cell *ProgramTemplateCell) { cell.Model += "-other" },
		func(cell *ProgramTemplateCell) { cell.ModelVersion += ".1" },
		func(cell *ProgramTemplateCell) { cell.HarnessVersion += ".1" },
		func(cell *ProgramTemplateCell) { cell.Serving += "-other" },
		func(cell *ProgramTemplateCell) { cell.Template = "mutation" },
		func(cell *ProgramTemplateCell) { cell.Strength = "weak" },
		func(cell *ProgramTemplateCell) { cell.Manifest = strings.Repeat("c", 64) },
	} {
		other := cell
		change(&other)
		if other.measurement(encode(row)) != nil {
			t.Fatalf("stale evidence accepted %+v", other)
		}
	}
	row.WithLine.Metrics.Goodput = .5
	if row.LineAllowed() || !row.InstructionsAllowed() {
		t.Fatal("neutral line offered")
	}
	row.WithLine.Metrics.Goodput = .8
	row.WithLine.Lower = -2
	row.WithLine.Metrics.Success = 5.0 / 6
	row.WithLine.Metrics.NanoUsdPerPass = 24
	if row.LineAllowed() {
		t.Fatal("higher goodput hid a success drop")
	}
	row.Instructions.Lower = -2
	row.Instructions.Metrics = row.WithLine.Metrics
	if row.InstructionsAllowed() || row.LineAllowed() {
		t.Fatal("harmful instructions offered")
	}
	row.Goal.Success = math.NaN()
	if row.valid() {
		t.Fatal("non-finite report accepted")
	}
}
