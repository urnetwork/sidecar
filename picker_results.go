//go:build !ios_extension

// Public held-out evidence, indexed by release, task, combination and round.
package sidecar

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Publish only the task id, type and digest. The private inputs never leave the bench.
type PickerCommitment struct {
	Id     string     `json:"id"`
	Task   PickerTask `json:"task"`
	Digest string     `json:"sha256"`
}

// Verify a complete set before the bench accepts any run.
func CheckPickerCommitments(commitments []PickerCommitment) error {
	settings := DefaultPickerSettings()
	seen := map[string]bool{}
	digests := map[string]bool{}
	counts := map[PickerTask]int{}
	for _, task := range commitments {
		digest, err := hex.DecodeString(task.Digest)
		if task.Id == "" || seen[task.Id] || digests[task.Digest] || task.Task.Label() == "" || err != nil || len(digest) != sha256.Size || strings.ToLower(task.Digest) != task.Digest {
			return errors.New("invalid benchmark commitment")
		}
		seen[task.Id] = true
		digests[task.Digest] = true
		counts[task.Task]++
	}
	for _, task := range PickerTasks() {
		if counts[task] != settings.TaskCount {
			return fmt.Errorf("need %d commitments for %s", settings.TaskCount, task)
		}
	}
	return nil
}

// Identify the serving and effective settings, including the baseline's.
type PickerSetup struct {
	Provider     string `json:"provider"`
	Serving      string `json:"serving"`
	Quantization string `json:"quantization"`
	Parser       string `json:"parser,omitempty"`
	Effort       string `json:"effort"`
	Strength     string `json:"strength"`
}

// Check that settings were stated even on single-member runs.
func (self PickerSetup) valid() bool {
	return self.Provider != "" && self.Serving != "" && self.Quantization != "" && self.Effort != "" && (self.Strength == "strong" || self.Strength == "weak")
}

// Bind one observed run to a committed task and an independent round.
type PickerTrial struct {
	TaskId        string       `json:"task_id"`
	Round         int64        `json:"round"`
	BudgetNanoUsd int64        `json:"budget_nano_usd"`
	Capped        bool         `json:"capped"`
	Counts        PickerCounts `json:"counts"`
}

// Store the run counts without any server-selected prices or multiple.
type PickerMeasurement struct {
	Task        PickerTask    `json:"task"`
	Combination string        `json:"combination"`
	Bench       string        `json:"bench"`
	Date        string        `json:"date"`
	Worker      PickerSetup   `json:"worker"`
	Mentor      *PickerSetup  `json:"mentor,omitempty"`
	Trials      []PickerTrial `json:"trials"`
}

// Reject incomplete setup before a provider is charged and again on policy verification.
func (self PickerMeasurement) ValidSetup() bool {
	pair, ok := ParsePickerCombination(self.Combination)
	return ok && self.Task.Label() != "" && self.Worker.valid() && pickerValidDate(self.Date) && self.Bench != "" &&
		(self.Mentor != nil) == (pair.Mentor != "") &&
		(self.Mentor == nil || (self.Mentor.valid() && self.Task != PickerChat))
}

// Keep the published hashes of a superseded bench release.
type PickerCommitmentSet struct {
	Bench       string             `json:"bench"`
	Commitments []PickerCommitment `json:"commitments"`
}

// This is the signed policy's cumulative tags line. Each bench keeps its own commitments
// so a superseded set can remain visible until a complete replacement arrives.
type PickerResults struct {
	Bench       string                `json:"bench"`
	Commitments []PickerCommitment    `json:"commitments"`
	Previous    []PickerCommitmentSet `json:"previous,omitempty"`
	Cells       []PickerMeasurement   `json:"cells"`
}

// Require a precise, machine-readable price or measurement date.
func pickerValidDate(date string) bool {
	_, err := time.Parse(time.DateOnly, date)
	return err == nil
}

// Reject ambiguous cells, repeated trials, absent settings and incomplete evidence.
func (self PickerResults) Validate() error {
	if self.Bench == "" {
		return errors.New("missing bench release")
	}
	settings := DefaultPickerSettings()
	benchmarks := map[string]map[string]PickerTask{}
	for _, set := range append([]PickerCommitmentSet{{Bench: self.Bench, Commitments: self.Commitments}}, self.Previous...) {
		if benchmarks[set.Bench] != nil || set.Bench == "" {
			return errors.New("ambiguous benchmark release")
		}
		if err := CheckPickerCommitments(set.Commitments); err != nil {
			return err
		}
		tasks := map[string]PickerTask{}
		for _, task := range set.Commitments {
			tasks[task.Id] = task.Task
		}
		benchmarks[set.Bench] = tasks
	}
	seen := map[pickerCellId]bool{}
	for _, cell := range self.Cells {
		id := pickerCellId{Task: cell.Task, Combination: cell.Combination}
		if seen[id] || !cell.ValidSetup() || len(cell.Trials) != settings.TaskCount*settings.RoundCount {
			return errors.New("invalid benchmark measurement")
		}
		seen[id] = true
		rounds := map[string]map[int64]bool{}
		for _, trial := range cell.Trials {
			if rounds[trial.TaskId] == nil {
				rounds[trial.TaskId] = map[int64]bool{}
			}
			if trial.Round < 1 || trial.Round > int64(settings.RoundCount) || rounds[trial.TaskId][trial.Round] ||
				benchmarks[cell.Bench][trial.TaskId] != cell.Task || trial.BudgetNanoUsd < settings.MinimumBudgetNanoUsd || !trial.Counts.Valid() ||
				(cell.Mentor == nil && trial.Counts.Mentor != (PickerUsage{})) ||
				(trial.Counts.Passed && (trial.Counts.Useful.Calls == 0 || trial.Counts.Useful.Tokens.raw() == 0)) {
				return errors.New("invalid benchmark trial")
			}
			rounds[trial.TaskId][trial.Round] = true
		}
	}
	return nil
}

// Key the worker, role, mentor and task together.
type pickerCellId struct {
	Task        PickerTask
	Combination string
}

// Refuse a new task digest under an existing release id, or a missing or older measurement.
func (self PickerResults) Retains(previous PickerResults) bool {
	commitments := map[string][]PickerCommitment{self.Bench: self.Commitments}
	for _, prior := range self.Previous {
		commitments[prior.Bench] = prior.Commitments
	}
	if !slices.Equal(commitments[previous.Bench], previous.Commitments) {
		return false
	}
	for _, prior := range previous.Previous {
		if !slices.Equal(commitments[prior.Bench], prior.Commitments) {
			return false
		}
	}
	newest := map[pickerCellId]string{}
	for _, cell := range self.Cells {
		newest[pickerCellId{Task: cell.Task, Combination: cell.Combination}] = cell.Date
	}
	for _, cell := range previous.Cells {
		if newest[pickerCellId{Task: cell.Task, Combination: cell.Combination}] < cell.Date {
			return false
		}
	}
	return true
}
