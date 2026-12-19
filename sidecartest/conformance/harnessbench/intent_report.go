package harnessbench

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// IntentReport preserves question positions and observed implied work beside checker results.
// A proposed action never counts as one that was performed.
type IntentReport struct {
	Runs          int
	Passed        int
	Questions     int
	Needless      int
	QuestionTurns []int
	Done          int
	Offered       int
}

// Observe accepts positions in turn order, including two questions asked on the same turn.
func (self *IntentReport) Observe(observation IntentObservation, turns int) error {
	if turns < 1 || observation.Needless < 0 || observation.Needless > len(observation.QuestionTurns) ||
		!slices.IsSorted(observation.QuestionTurns) {
		return errors.New("invalid question counts")
	}
	for _, turn := range observation.QuestionTurns {
		if turn < 1 || turn > turns {
			return errors.New("question outside the run")
		}
	}
	for _, names := range [][]string{observation.Done, observation.Offered} {
		seen := map[string]bool{}
		for _, name := range names {
			if strings.TrimSpace(name) == "" || seen[name] {
				return errors.New("invalid implied work observation")
			}
			seen[name] = true
		}
	}
	self.Runs++
	if observation.Passed {
		self.Passed++
	}
	self.Questions += len(observation.QuestionTurns)
	self.Needless += observation.Needless
	self.QuestionTurns = append(self.QuestionTurns, observation.QuestionTurns...)
	self.Done += len(observation.Done)
	self.Offered += len(observation.Offered)
	return nil
}

// IntentTrial runs one held-out scripted person against one setting of a calibrated model.
type IntentTrial func(context.Context, SettingRequest, IntentHoldout) (CalibrationObservation, IntentObservation, error)

// IntentDecision keeps the two question reports next to the paired goodput and success interval.
type IntentDecision struct {
	Setting *SettingDecision
	Off     IntentReport
	On      IntentReport
}

// MeasureIntentSetting uses only the four untrained fixtures. Both arms share the selected
// effort and calibrated limit, with fresh records from the runner for every observation.
func (self *ModelCalibration) MeasureIntentSetting(ctx context.Context, name string, current bool, run IntentTrial) (*IntentDecision, error) {
	switch name {
	case "require_intent", "question_cap", "situation_note", "ask_and_continue":
	default:
		return nil, errors.New("not an intent setting")
	}
	if self == nil || self.selectedEffort == "" || run == nil {
		return nil, errors.New("intent setting needs a calibrated model")
	}
	seen := maps.Clone(self.runIds)
	profiles := maps.Clone(self.profiles)
	report := &IntentDecision{}
	var rows []settingTask
	for index, task := range IntentHoldouts() {
		id := fmt.Sprintf("held-intent-%d", index+1)
		request := CalibrationRequest{Provenance: self.pins, TaskId: id, Strength: self.defaultStrength, Effort: self.selectedEffort, Limit: self.settings.runLimit(taskSizeMedium, self.pins.Billing)}
		expected := map[string]expectedTask{id: {limit: request.Limit}}
		row := settingTask{}
		for round := 1; round <= self.settings.RoundCount; round++ {
			for _, enabled := range []bool{false, true} {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				result, observed, err := run(ctx, SettingRequest{Trial: request, Setting: name, Enabled: enabled, Round: round}, task)
				if err != nil {
					return nil, err
				}
				if result.Request != request || observed.Passed != (result.Run.Checker == CheckerPass && result.Run.Record == RecordClean) {
					return nil, errors.New("intent observation disagrees with its checked run")
				}
				if err := scoreRound(&Score{ChargeMeasured: true}, []TaskRun{result.Run}, expected, seen, profiles); err != nil {
					return nil, err
				}
				arm := &report.Off
				if enabled {
					arm = &report.On
					row.on = append(row.on, result)
				} else {
					row.off = append(row.off, result)
				}
				if err := arm.Observe(observed, *result.Run.Turns); err != nil {
					return nil, err
				}
			}
		}
		rows = append(rows, row)
	}
	decision, err := self.settings.decideSetting(ctx, name, current, rows, defaultModelCalibrationSettings().BootstrapDrawCount)
	if err != nil {
		return nil, err
	}
	report.Setting = decision
	return report, nil
}
