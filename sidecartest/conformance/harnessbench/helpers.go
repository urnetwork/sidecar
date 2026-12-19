// Optional delegation is measured separately from the original tasks that require a helper (§42.14).

package harnessbench

import (
	"context"
	"errors"
	"fmt"
	"maps"
)

// The worker sees the same optional-helper task twice. Only the availability of agent_launch changes.
type HelperRequest struct {
	Trial       CalibrationRequest
	AllowLaunch bool
}

// The record, including children charged to the run. An allowed launch need not be used.
type HelperObservation struct {
	Measurement CalibrationObservation
	AllowLaunch bool
	Children    int
}

// A paired run from the fixture release. Its capacity and deadline rules are unchanged.
type HelperRunner func(context.Context, HelperRequest) (HelperObservation, error)

// Preserve a task's own verdicts as well as the aggregate cost. An optional run may finish alone.
type HelperPair struct {
	Alone    HelperObservation
	Optional HelperObservation
}

// This comparison reports both choices. It never mandates delegation or replaces a required task.
type HelperReport struct {
	Pairs    []HelperPair
	Alone    SettingReport
	Optional SettingReport
}

// Run each variant once on each applicable helper task. Every observation must come from the pinned
// model at its calibrated effort and budget, with a new run id and the original profile.
func (self *ModelCalibration) CompareHelpers(ctx context.Context, run HelperRunner) (*HelperReport, error) {
	if self == nil || self.selectedEffort == "" || run == nil {
		return nil, errors.New("helper comparison requires a calibrated model")
	}
	report := &HelperReport{}
	seen := maps.Clone(self.runIds)
	profiles := maps.Clone(self.profiles)
	var alone, optional settingTotals
	for _, task := range taskDefinitions(self.pins.Milestone) {
		switch task.id {
		case "HB-39", "HB-40", "HB-41", "HB-42", "HB-43", "HB-44":
		default:
			continue
		}
		trial := CalibrationRequest{Provenance: self.pins, TaskId: task.id, Strength: self.defaultStrength, Effort: self.selectedEffort, Limit: self.settings.runLimit(task.size, self.pins.Billing)}
		expected := map[string]expectedTask{task.id: {limit: trial.Limit, requiredProfile: task.requiredProfile}}
		pair := HelperPair{}
		for _, allow := range []bool{false, true} {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			result, err := run(ctx, HelperRequest{Trial: trial, AllowLaunch: allow})
			if err != nil {
				return nil, err
			}
			observation := result.Measurement
			if result.AllowLaunch != allow || result.Children < 0 || !allow && result.Children != 0 || observation.Request != trial {
				return nil, fmt.Errorf("changed the delegation trial for %s", task.id)
			}
			if err := scoreRound(&Score{ChargeMeasured: true}, []TaskRun{observation.Run}, expected, seen, profiles); err != nil {
				return nil, err
			}
			totals := &alone
			if allow {
				pair.Optional = result
				totals = &optional
			} else {
				pair.Alone = result
			}
			if err := totals.add(observation); err != nil {
				return nil, err
			}
		}
		report.Pairs = append(report.Pairs, pair)
	}
	var err error
	report.Alone, _, err = alone.report("one agent")
	if err != nil {
		return nil, err
	}
	report.Optional, _, err = optional.report("helpers optional")
	if err != nil {
		return nil, err
	}
	return report, nil
}
