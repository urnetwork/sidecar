//go:build !ios_extension

// A release carries only measured template comparisons. It contains no model
// answers, repository paths, held-out fixtures or individual run identifiers.
package sidecar

import (
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"math"
	"strings"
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

// A missing, ambiguous or unmeasured model cannot inherit another cell's tag.
func (self ProgramTemplateCell) Measurement() *ProgramTemplateMeasurement {
	return self.measurement(templateBenchReport)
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
