package picker

import (
	"cmp"
	"errors"
	"slices"
)

// Cell names one set of twenty-four runs.
type Cell struct {
	Task        Task   `json:"task"`
	Combination string `json:"combination"`
}

// Comparison keeps the frozen projection beside the tag recomputed from the raw counts.
// The current tag can still be projected if the measured baseline is unavailable.
type Comparison struct {
	Projection Tag `json:"projection"`
	Current    Tag `json:"current"`
}

// Coverage counts untagged and stale cells separately for each type. Stale is a subset of measured.
type Coverage struct {
	Task      Task `json:"task"`
	Measured  int  `json:"measured"`
	Projected int  `json:"projected"`
	Stale     int  `json:"stale"`
	Untagged  int  `json:"untagged"`
}

// Report is the public recomputation beside the two signed inputs.
// The figures here never enter the policy or the release price table.
type Report struct {
	Version      string       `json:"version"`
	Bench        string       `json:"bench"`
	SpentNanoUsd int64        `json:"spent_nano_usd"`
	Rows         []Comparison `json:"rows"`
	Coverage     []Coverage   `json:"coverage"`
}

// Report includes every frozen candidate, even local models without estimates, each
// measurement's own date, and enough information to see which projection it replaced.
func (self Release) Report(results *Results, spentNanoUsd int64) (*Report, error) {
	if spentNanoUsd < 0 {
		return nil, errors.New("invalid benchmark spend")
	}
	projections, err := NewTable(self, nil)
	if err != nil {
		return nil, err
	}
	current, err := NewTable(self, results)
	if err != nil {
		return nil, err
	}
	report := &Report{Version: self.Version, Bench: current.bench, SpentNanoUsd: spentNanoUsd}
	for _, task := range Tasks() {
		var ids []string
		for _, model := range self.Models {
			ids = append(ids, model.Id)
		}
		for _, combination := range current.Combinations(task) {
			if combination.Mentor != "" && current.prices[combination.Worker].Id != "" && current.prices[combination.Mentor].Id != "" {
				ids = append(ids, combination.Id())
			}
		}
		slices.Sort(ids)
		coverage := Coverage{Task: task}
		for _, id := range ids {
			row := Comparison{Projection: projections.Lookup(task, id), Current: current.Lookup(task, id)}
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

// RefreshOrder accepts only the release's device defaults and the recommendations
// for the bench's representative devices. Personal choices never enter the queue.
func (self Report) RefreshOrder(release Release, localDefaults []string, recommended []Cell) []Cell {
	models := map[string]Model{}
	for _, model := range release.Models {
		models[model.Id] = model
	}
	rank := func(cell Cell) int {
		if cell.Combination == release.Baseline {
			return 0
		}
		if i := slices.Index(localDefaults, cell.Combination); i >= 0 && models[cell.Combination].Route == "local" {
			return 1 + i
		}
		if slices.Contains(recommended, cell) {
			return 1 + len(localDefaults)
		}
		pair, _ := ParseCombination(cell.Combination)
		if models[pair.Worker].Route != "local" {
			return 2 + len(localDefaults)
		}
		return 3 + len(localDefaults)
	}
	var pending []Cell
	for _, row := range self.Rows {
		if row.Current.Measured == "" || row.Current.Stale {
			pending = append(pending, Cell{Task: row.Current.Task, Combination: row.Current.Combination})
		}
	}
	slices.SortStableFunc(pending, func(left Cell, right Cell) int {
		return cmp.Compare(rank(left), rank(right))
	})
	return pending
}
