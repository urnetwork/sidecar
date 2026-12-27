//go:build !ios_extension

// A release carries only measured template comparisons. It contains no model
// answers, repository paths, held-out fixtures or individual run identifiers.
package sidecar

import (
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"math"
	"strings"
	"sync/atomic"
)

// The release, model, serving, strength and instructions measured together.
type ProgramTemplateCell struct {
	Template       string `json:"template"`
	Manifest       string `json:"manifest"`
	Model          string `json:"model"`
	ModelVersion   string `json:"model_version"`
	Strength       string `json:"strength"`
	HarnessVersion string `json:"harness_version"`
	Serving        string `json:"serving"`
}

// One arm's cost includes all attempts. The lower endpoint is a count of
// successes at the shared denominator of paired tasks times rounds.
type ProgramTemplateArm struct {
	Metrics PickerMetrics `json:"metrics"`
	Lower   int           `json:"lower"`
	Upper   int           `json:"upper"`
}

// Compare the instructions with the goal, then the proposed AGENTS.md line
// with those same instructions. A line is optional, and always measured apart.
type ProgramTemplateMeasurement struct {
	Cell         ProgramTemplateCell `json:"cell"`
	Fixture      string              `json:"fixture"`
	Rounds       int                 `json:"rounds"`
	Goal         PickerMetrics       `json:"goal"`
	Instructions ProgramTemplateArm  `json:"instructions"`
	Line         string              `json:"line,omitempty"`
	WithLine     *ProgramTemplateArm `json:"with_line,omitempty"`
}

// A signed release with no bench evidence offers no figures and no line.
//
//go:embed programtemplates/evals/report.json
var templateBenchReport []byte

// A release's template manifest and archives, with the bench's report of them.
type templateReleaseSource struct {
	files  fs.FS
	report []byte
}

// The release a test world stands in for the embedded one. Only the
// sidecar_testhooks build can set it, so a shipped build reads its own files.
var templateReleaseStandIn atomic.Pointer[templateReleaseSource]

// Confirm a complete measurement before using it in a gallery or preview.
func (self ProgramTemplateMeasurement) valid() bool {
	cell := self.Cell
	digest, err := hex.DecodeString(cell.Manifest)
	if cell.Template == "" || err != nil || len(digest) != 32 || strings.ToLower(cell.Manifest) != cell.Manifest || cell.Model == "" || cell.ModelVersion == "" ||
		cell.HarnessVersion == "" || cell.Serving == "" || self.Fixture == "" || (cell.Strength != "weak" && cell.Strength != "strong") ||
		self.Rounds < 3 || self.Rounds > 6 || (self.WithLine == nil) != (self.Line == "") || strings.ContainsAny(self.Line, "\r\n\x00") {
		return false
	}
	total := 2 * self.Rounds
	validScore := func(metrics PickerMetrics) bool {
		if metrics.Success < 0 || metrics.Success > 1 || metrics.NanoUsd <= 0 ||
			math.Abs(float64(total)*metrics.Success-math.Round(float64(total)*metrics.Success)) > 1e-9 {
			return false
		}
		for _, value := range []float64{metrics.Success, metrics.NanoUsd, metrics.Goodput, metrics.Behavioral, metrics.NanoUsdPerPass, metrics.MinutesPerPass} {
			if value < 0 || math.IsNaN(value) || math.IsInf(value, 0) {
				return false
			}
		}
		if metrics.Success == 0 {
			return metrics.NanoUsdPerPass == 0 && metrics.MinutesPerPass == 0 && metrics.Goodput == 0 && metrics.Behavioral == 0
		}
		expectedCharge := metrics.NanoUsd / math.Round(float64(total)*metrics.Success)
		return metrics.NanoUsdPerPass > 0 && metrics.MinutesPerPass > 0 && math.Abs(metrics.NanoUsdPerPass-expectedCharge) <= expectedCharge*1e-9
	}
	validArm := func(arm ProgramTemplateArm, baseline PickerMetrics) bool {
		difference := int(math.Round(float64(total) * (arm.Metrics.Success - baseline.Success)))
		return validScore(arm.Metrics) && -total <= arm.Lower && arm.Lower <= difference && difference <= arm.Upper && arm.Upper <= total
	}
	return validScore(self.Goal) && validArm(self.Instructions, self.Goal) && (self.WithLine == nil || validArm(*self.WithLine, self.Instructions.Metrics))
}

// Use the same strict lower bound as the paired strength test in §31.4.
func (self ProgramTemplateMeasurement) InstructionsAllowed() bool {
	return self.valid() && self.Instructions.Metrics.Success > 0 && 100*self.Instructions.Lower > -3*(2*self.Rounds)
}

// An instruction gain alone cannot justify an extra line in a repository.
func (self ProgramTemplateMeasurement) LineAllowed() bool {
	return self.InstructionsAllowed() && self.WithLine != nil && 100*self.WithLine.Lower > -3*(2*self.Rounds) &&
		self.WithLine.Metrics.Goodput > self.Instructions.Metrics.Goodput
}

// One measured template and model as the gallery and the preview show them, for what the release sends that model: the
// template's instructions where they may ship, else its goal alone. Whole runs are counted, so every surface rounds alike.
type ProgramTemplateTests struct {
	Model          string `json:"model"`
	Strength       string `json:"strength"`
	Runs           int    `json:"runs"`
	Passed         int    `json:"passed"`
	NanoUsdPerPass uint64 `json:"nano_usd_per_pass,omitempty"`
	Summary        string `json:"summary"`
}

// A line for the repository's AGENTS.md, offered only with the measurement that earned it (§41.20).
type ProgramTemplateLine struct {
	Path    string `json:"path"`
	Text    string `json:"text"`
	Model   string `json:"model"`
	Summary string `json:"summary"`
}

// The runs of an arm that passed, of every task in every round.
func (self ProgramTemplateMeasurement) passed(metrics PickerMetrics) int {
	return int(math.Round(float64(2*self.Rounds) * metrics.Success))
}

// See ProgramTemplateTests.
func (self ProgramTemplateMeasurement) tests() *ProgramTemplateTests {
	metrics := self.Goal
	if self.InstructionsAllowed() {
		metrics = self.Instructions.Metrics
	}
	tests := &ProgramTemplateTests{Model: self.Cell.Model, Strength: self.Cell.Strength, Runs: 2 * self.Rounds, Passed: self.passed(metrics)}
	tests.Summary = fmt.Sprintf("In our tests, %.0f%% of tasks finished with %s", 100*metrics.Success, self.Cell.Model)
	if metrics.NanoUsdPerPass > 0 {
		tests.NanoUsdPerPass = uint64(math.Round(metrics.NanoUsdPerPass))
		tests.Summary += fmt.Sprintf(", at about $%.2f per finished task", metrics.NanoUsdPerPass/1e9)
	}
	tests.Summary += "."
	return tests
}

// The line for path where the bench measured it raising this model's goodput, or nil.
func (self ProgramTemplateMeasurement) line(path string) *ProgramTemplateLine {
	if !self.LineAllowed() {
		return nil
	}
	gain := "goodput"
	if before := self.Instructions.Metrics.Goodput; before > 0 {
		gain = fmt.Sprintf("goodput by %.0f%%", max(1, 100*(self.WithLine.Metrics.Goodput/before-1)))
	}
	return &ProgramTemplateLine{Path: path, Text: self.Line, Model: self.Cell.Model,
		Summary: fmt.Sprintf("In our tests, this line raised %s with %s: %d of %d runs passed with it and %d without.",
			gain, self.Cell.Model, self.passed(self.WithLine.Metrics), 2*self.Rounds, self.passed(self.Instructions.Metrics))}
}

// The report of the release this build reads.
func templateReleaseReport() []byte {
	if release := templateReleaseStandIn.Load(); release != nil {
		return release.report
	}
	return templateBenchReport
}

// Every pair the bench measured of one template's exact files. A pair measured twice, or against other files, has none.
func templateReleaseTests(template, manifest string) []ProgramTemplateTests {
	report := templateReleaseReport()
	var rows []ProgramTemplateMeasurement
	if json.Unmarshal(report, &rows) != nil {
		return nil
	}
	var tests []ProgramTemplateTests
	for _, row := range rows {
		if row.Cell.Template != template || row.Cell.Manifest != manifest {
			continue
		}
		if measured := row.Cell.measurement(report); measured != nil {
			tests = append(tests, *measured.tests())
		}
	}
	return tests
}

// A missing, ambiguous or unmeasured model cannot inherit another cell's tag.
func (self ProgramTemplateCell) Measurement() *ProgramTemplateMeasurement {
	return self.measurement(templateReleaseReport())
}

// The only production caller reads the release's embedded report.
func (self ProgramTemplateCell) measurement(report []byte) *ProgramTemplateMeasurement {
	var rows []ProgramTemplateMeasurement
	if json.Unmarshal(report, &rows) != nil {
		return nil
	}
	var match *ProgramTemplateMeasurement
	for i := range rows {
		if rows[i].Cell == self {
			if match != nil || !rows[i].valid() {
				return nil
			}
			match = &rows[i]
		}
	}
	return match
}
