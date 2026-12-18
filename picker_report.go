//go:build !ios_extension

// Recomputation and refresh order for the public evidence. Device choices stay local.
package sidecar

import (
	"cmp"
	"errors"
	"slices"
)

// Name one set of twenty-four runs.
type PickerCell struct {
	Task        PickerTask `json:"task"`
	Combination string     `json:"combination"`
}

// Keep the frozen projection beside the tag recomputed from the raw counts.
// The current tag can still be projected if the measured baseline is unavailable.
type PickerComparison struct {
	Projection PickerTag `json:"projection"`
	Current    PickerTag `json:"current"`
}

// Count untagged and stale cells separately for each type. Stale is a subset of measured.
type PickerCoverage struct {
	Task      PickerTask `json:"task"`
	Measured  int        `json:"measured"`
	Projected int        `json:"projected"`
	Stale     int        `json:"stale"`
	Untagged  int        `json:"untagged"`
}

// This is the public recomputation beside the two signed inputs.
// The figures here never enter the policy or the release price table.
type PickerReport struct {
	Version      string             `json:"version"`
	Bench        string             `json:"bench"`
	SpentNanoUsd int64              `json:"spent_nano_usd"`
	Rows         []PickerComparison `json:"rows"`
	Coverage     []PickerCoverage   `json:"coverage"`
}

// Include every frozen candidate, even local models without estimates, each
// measurement's own date, and enough information to see which projection it replaced.
func (self PickerRelease) Report(results *PickerResults, spentNanoUsd int64) (*PickerReport, error) {
	if spentNanoUsd < 0 {
		return nil, errors.New("invalid benchmark spend")
	}
	projections, err := NewPickerTable(self, nil)
	if err != nil {
		return nil, err
	}
	current, err := NewPickerTable(self, results)
	if err != nil {
		return nil, err
	}
	report := &PickerReport{Version: self.Version, Bench: current.bench, SpentNanoUsd: spentNanoUsd}
	for _, task := range PickerTasks() {
		var ids []string
		for _, model := range self.Models {
			ids = append(ids, model.Id)
		}
		for _, combination := range current.combinations(task) {
			if combination.Mentor != "" && current.prices[combination.Worker].Id != "" && current.prices[combination.Mentor].Id != "" {
				ids = append(ids, combination.Id())
			}
		}
		slices.Sort(ids)
		coverage := PickerCoverage{Task: task}
		for _, id := range ids {
			row := PickerComparison{Projection: projections.Lookup(task, id), Current: current.Lookup(task, id)}
			report.Rows = append(report.Rows, row)
			switch {
			case row.Current.Measured != "":
				coverage.Measured++
				if row.Current.Stale {
					coverage.Stale++
				}
			case row.Current.Projected:
				coverage.Projected++
			default:
				coverage.Untagged++
			}
		}
		report.Coverage = append(report.Coverage, coverage)
	}
	return report, nil
}

// Accept only the release's device defaults and the recommendations
// for the bench's representative devices. Personal choices never enter the queue.
func (self PickerReport) RefreshOrder(release PickerRelease, localDefaults []string, recommended []PickerCell) []PickerCell {
	models := map[string]PickerModel{}
	for _, model := range release.Models {
		models[model.Id] = model
	}
	rank := func(cell PickerCell) int {
		if cell.Combination == release.Baseline {
			return 0
		}
		if i := slices.Index(localDefaults, cell.Combination); i >= 0 && models[cell.Combination].Route == "local" {
			return 1 + i
		}
		if slices.Contains(recommended, cell) {
			return 1 + len(localDefaults)
		}
		pair, _ := ParsePickerCombination(cell.Combination)
		if models[pair.Worker].Route != "local" {
			return 2 + len(localDefaults)
		}
		return 3 + len(localDefaults)
	}
	var pending []PickerCell
	for _, row := range self.Rows {
		if row.Current.Measured == "" || row.Current.Stale {
			pending = append(pending, PickerCell{Task: row.Current.Task, Combination: row.Current.Combination})
		}
	}
	slices.SortStableFunc(pending, func(left PickerCell, right PickerCell) int {
		return cmp.Compare(rank(left), rank(right))
	})
	return pending
}
