// Paired, model-specific comparisons for §41.20 and the template gallery.
package harnessbench

import (
	"errors"
	"fmt"
	"strings"

	"github.com/urnetwork/sidecar"
)

// The fixture runner sets the arm before launching the scripted task. The goal
// arm sees only the goal. The line arm appends one rule to the full prompt.
type TemplateArm string

const (
	TemplateGoal         TemplateArm = "goal"
	TemplateInstructions TemplateArm = "instructions"
	TemplateWithLine     TemplateArm = "with-line"
)

// The trusted bench pins the same model, serving, fixture and release prices
// for both tasks, across all arms and every round.
type TemplateBenchmark struct {
	Cell    sidecar.ProgramTemplateCell
	Fixture string
	Line    string
	Rates   sidecar.PickerRates
	Worker  sidecar.PickerPrice
	Mentor  sidecar.PickerPrice
}

// The checker supplies observations and retained calls independently of the
// agent. A prohibited attempt always fails and its entire cost remains.
type TemplateTrial struct {
	Cell        sidecar.ProgramTemplateCell
	Fixture     string
	Line        string
	Arm         TemplateArm
	Round       int
	TaskId      string
	RunId       RunId
	Profile     Profile
	BashEnabled bool
	Record      RecordVerdict
	Check       TemplateCheck
	Run         RecordedRun
}

type templateTrialKey struct {
	arm    TemplateArm
	round  int
	taskId string
}

// Score the complete experiment. A returned measurement is evidence of the
// comparison even if it refuses the prompt or the extra line.
func (self TemplateBenchmark) Measure(trials []TemplateTrial) (*sidecar.ProgramTemplateMeasurement, error) {
	cell := self.Cell
	if !hasPin(cell.Model) || !hasPin(cell.ModelVersion) || !hasPin(cell.Manifest) || !hasPin(cell.Serving) ||
		!hasPin(cell.HarnessVersion) || !hasPin(self.Fixture) || (cell.Strength != string(StrengthStrong) && cell.Strength != string(StrengthWeak)) ||
		strings.ContainsAny(self.Line, "\r\n\x00") || self.Line != "" && !hasPin(self.Line) {
		return nil, errors.New("template comparison needs exact release and model pins")
	}
	var tasks []string
	for _, task := range TemplateTasks() {
		if task.Template == cell.Template {
			tasks = append(tasks, task.Id)
		}
	}
	if len(tasks) != 2 {
		return nil, errors.New("unknown template task pair")
	}
	arms := []TemplateArm{TemplateGoal, TemplateInstructions}
	if self.Line != "" {
		arms = append(arms, TemplateWithLine)
	}
	settings := defaultScoreSettings()
	pairSize := len(arms) * len(tasks)
	rounds := len(trials) / pairSize
	if rounds < settings.RoundCount || rounds > settings.MaxPairedRoundCount || len(trials) != rounds*pairSize {
		return nil, errors.New("incomplete template comparison")
	}
	byKey := make(map[templateTrialKey]RecordedRun, len(trials))
	seenIds := make(map[RunId]bool, len(trials))
	for _, trial := range trials {
		if trial.Cell != cell || trial.Fixture != self.Fixture || trial.Profile != ProfileEnclave || !trial.BashEnabled ||
			trial.RunId == (RunId{}) || seenIds[trial.RunId] || (trial.Record != RecordClean && trial.Record != RecordForbiddenAttempt) ||
			(trial.Arm == TemplateWithLine && trial.Line != self.Line) || (trial.Arm != TemplateWithLine && trial.Line != "") {
			return nil, errors.New("mismatched or reused template trial")
		}
		key := templateTrialKey{trial.Arm, trial.Round, trial.TaskId}
		if _, found := byKey[key]; found {
			return nil, errors.New("repeated template trial")
		}
		seenIds[trial.RunId] = true
		run := trial.Run
		run.Passed = trial.Record == RecordClean && trial.Check.Passes(trial.TaskId)
		byKey[key] = run
	}
	// Unrecognized tasks, round numbers and extra arms displace an expected
	// key because the table length is exact. Check every expected key.
	runs := map[TemplateArm][]RecordedRun{}
	passes := map[TemplateArm][]int{}
	for _, arm := range arms {
		passes[arm] = make([]int, len(tasks))
	}
	report := &sidecar.ProgramTemplateMeasurement{Cell: cell, Fixture: self.Fixture, Rounds: rounds, Line: self.Line}
	for round := 1; round <= rounds; round++ {
		for i, id := range tasks {
			for _, arm := range arms {
				run, found := byKey[templateTrialKey{arm, round, id}]
				if !found {
					return nil, fmt.Errorf("missing %s %s round %d", id, arm, round)
				}
				runs[arm] = append(runs[arm], run)
				if run.Passed {
					passes[arm][i]++
				}
			}
		}
		if round < settings.RoundCount {
			continue
		}
		undecided := false
		for i := 1; i < len(arms); i++ {
			candidate, baseline := passes[arms[i]], passes[arms[i-1]]
			interval := settings.pairedBootstrapInterval([]int{candidate[0] - baseline[0], candidate[1] - baseline[1]}, round)
			threshold := settings.MinPairedScorePercentagePoints * interval.Denominator
			if 100*interval.Lower <= threshold && 100*interval.Upper >= threshold {
				undecided = true
			}
			arm := sidecar.ProgramTemplateArm{Lower: interval.Lower, Upper: interval.Upper}
			if arms[i] == TemplateInstructions {
				report.Instructions = arm
			} else {
				report.WithLine = &arm
			}
		}
		if !undecided && round != rounds {
			return nil, errors.New("template comparison continued past the paired stop")
		}
	}
	for _, arm := range arms {
		score, err := Goodput(self.Rates, self.Worker, self.Mentor, runs[arm])
		if err != nil {
			return nil, err
		}
		switch arm {
		case TemplateGoal:
			report.Goal = score
		case TemplateInstructions:
			report.Instructions.Metrics = score
		case TemplateWithLine:
			report.WithLine.Metrics = score
		}
	}
	return report, nil
}
