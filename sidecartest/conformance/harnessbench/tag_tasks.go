// Validate a complete private cell before attempting any of its paid trials.
package harnessbench

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
)

// Keep the operator's private input separate from the public digest.
type TagFixture struct {
	Id      string
	Task    sidecar.PickerTask
	Size    string
	Fixture []byte
	Key     []byte
	Checker []byte
}

// Length-prefix each input so an edit cannot move a byte across a boundary.
func (self TagFixture) Commitment() sidecar.PickerCommitment {
	digest := sha256.New()
	for _, part := range [][]byte{[]byte(self.Size), self.Fixture, self.Key, self.Checker} {
		digest.Write(binary.BigEndian.AppendUint64(nil, uint64(len(part))))
		digest.Write(part)
	}
	return sidecar.PickerCommitment{Id: self.Id, Task: self.Task, Digest: hex.EncodeToString(digest.Sum(nil))}
}

// Fill the remaining slots after the twenty existing held-out tasks have their types.
// No task used in training or prompt selection is eligible.
func TagAdditions(held []TagFixture) ([]TagFixture, error) {
	limits := sidecar.DefaultPickerSettings()
	if len(held) != limits.HoldoutCount {
		return nil, errors.New("need the twenty private holdouts")
	}
	seen := map[string]bool{}
	used := map[sidecar.PickerTask]int{}
	for _, task := range held {
		if task.Id == "" || seen[task.Id] || task.Task.Label() == "" || task.Task == sidecar.PickerChat ||
			strings.HasPrefix(task.Id, "HB-") || strings.HasPrefix(task.Id, "IT-") || strings.HasPrefix(task.Id, "TAG-") {
			return nil, errors.New("invalid private holdout")
		}
		seen[task.Id] = true
		used[task.Task]++
		if used[task.Task] > limits.TaskCount {
			return nil, errors.New("too many holdouts for one task type")
		}
	}
	var additions []TagFixture
	for _, task := range sidecar.PickerTasks() {
		size := taskSizeMedium
		switch task {
		case sidecar.PickerChat, sidecar.PickerQuickFix:
			size = taskSizeSmall
		case sidecar.PickerHardBug, sidecar.PickerBuild, sidecar.PickerFiles:
			size = taskSizeLarge
		}
		for index := range limits.TaskCount - used[task] {
			additions = append(additions, TagFixture{Id: fmt.Sprintf("TAG-%s-%02d", task, index+1), Task: task, Size: string(size)})
		}
	}
	return additions, nil
}

// Build the public evidence before a single run. Missing keys,
// checker source and substitute tasks all block publication.
func TagCommitments(held []TagFixture, additional []TagFixture) ([]sidecar.PickerCommitment, error) {
	expected, err := TagAdditions(held)
	if err != nil {
		return nil, err
	}
	if len(additional) != len(expected) {
		return nil, errors.New("need every additional tag fixture")
	}
	candidates := map[string]sidecar.PickerTask{}
	for _, task := range expected {
		candidates[task.Id] = task.Task
	}
	var result []sidecar.PickerCommitment
	settings := defaultScoreSettings()
	seen := map[string]bool{}
	for index, task := range slices.Concat(held, additional) {
		if len(bytes.TrimSpace(task.Fixture)) == 0 || len(bytes.TrimSpace(task.Key)) == 0 || len(bytes.TrimSpace(task.Checker)) == 0 ||
			settings.TaskTiers[taskSize(task.Size)].budgetNanoUsd == 0 || (index >= len(held) && candidates[task.Id] != task.Task) {
			return nil, errors.New("incomplete tag fixture")
		}
		commitment := task.Commitment()
		if seen[commitment.Digest] {
			return nil, errors.New("reused task fixture")
		}
		seen[commitment.Digest] = true
		result = append(result, commitment)
	}
	if err := sidecar.CheckPickerCommitments(result); err != nil {
		return nil, err
	}
	return result, nil
}

// Combine the task runner's public evidence and its private pass checks.
type TagTrial struct {
	Id            RunId
	CallRecord    RecordedRun
	Checker       CheckerVerdict
	Record        RecordVerdict
	Capped        bool
	ChargeNanoUsd int64
}

// Execute one private fixture on the pinned combination with an enforced limit.
type TagRunner func(context.Context, TagFixture, sidecar.PickerMeasurement, int64, int64) (TagTrial, error)

// Own one serial release run. A reserve remains spent when a provider fails to
// return accounting, or when the runner returns a record whose identity is ambiguous.
type TagBench struct {
	Results      sidecar.PickerResults
	LimitNanoUsd int64
	SpentNanoUsd int64
	Runs         map[RunId]bool
	measured     map[sidecar.PickerCell]bool
}

// Start only from already published commitments. Nothing here signs a file.
func NewTagBench(bench string, published []sidecar.PickerCommitment) (*TagBench, error) {
	results := sidecar.PickerResults{Bench: bench, Commitments: slices.Clone(published), Cells: []sidecar.PickerMeasurement{}}
	if err := results.Validate(); err != nil {
		return nil, err
	}
	return &TagBench{Results: results, LimitNanoUsd: sidecar.DefaultPickerSettings().ReleaseBudgetNanoUsd, Runs: map[RunId]bool{}, measured: map[sidecar.PickerCell]bool{}}, nil
}

// Recheck each digest before and after a run. Partial cells never enter Results.
// Retries within a run count once, and a forbidden attempt always fails the checker.
func (self *TagBench) Measure(ctx context.Context, cell sidecar.PickerMeasurement, fixtures []TagFixture, calibrated map[string]int64, run TagRunner) error {
	limits := sidecar.DefaultPickerSettings()
	if cell.Bench != self.Results.Bench || len(cell.Trials) > 0 || run == nil || !cell.ValidSetup() ||
		self.SpentNanoUsd < 0 || self.LimitNanoUsd < self.SpentNanoUsd || self.LimitNanoUsd > limits.ReleaseBudgetNanoUsd {
		return errors.New("invalid tag request")
	}
	// The candidate must own the observations it keeps, even if the caller
	// reuses storage for the next setup and the runner edits its request.
	cell.Trials = nil
	if cell.Mentor != nil {
		mentor := *cell.Mentor
		cell.Mentor = &mentor
	}
	key := sidecar.PickerCell{Task: cell.Task, Combination: cell.Combination}
	if self.measured == nil || self.measured[key] {
		return errors.New("cell already measured or bench was not initialized")
	}
	index := slices.IndexFunc(self.Results.Cells, func(previous sidecar.PickerMeasurement) bool {
		return previous.Task == cell.Task && previous.Combination == cell.Combination
	})
	if index >= 0 && self.Results.Cells[index].Date > cell.Date {
		return errors.New("cannot replace a cell with older measurements")
	}
	tasks := map[string]TagFixture{}
	for _, task := range fixtures {
		if _, ok := tasks[task.Id]; ok {
			return errors.New("duplicate private input")
		}
		tasks[task.Id] = task
	}
	settings := defaultScoreSettings()
	// Verify every private input in this cell before reserving even one trial.
	for _, commitment := range self.Results.Commitments {
		if commitment.Task == cell.Task && tasks[commitment.Id].Commitment() != commitment {
			return errors.New("private task differs from its published digest")
		}
	}
	for round := 1; round <= limits.RoundCount; round++ {
		for _, commitment := range self.Results.Commitments {
			if commitment.Task != cell.Task {
				continue
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			task := tasks[commitment.Id]
			if task.Commitment() != commitment {
				return errors.New("private task differs from its published digest")
			}
			floor := settings.TaskTiers[taskSize(task.Size)].budgetNanoUsd
			if floor == 0 {
				return errors.New("missing tag task size")
			}
			limit := max(int64(floor), calibrated[task.Size])
			if limit > self.LimitNanoUsd-self.SpentNanoUsd {
				return errors.New("tag release budget exhausted")
			}
			self.SpentNanoUsd += limit
			request := cell
			request.Trials = nil
			if request.Mentor != nil {
				mentor := *request.Mentor
				request.Mentor = &mentor
			}
			trial, err := run(ctx, task, request, int64(round), limit)
			if err != nil {
				return err
			}
			if task.Commitment() != commitment || trial.Id == (RunId{}) || self.Runs[trial.Id] || trial.ChargeNanoUsd < 0 || trial.ChargeNanoUsd > limit ||
				(trial.Checker != CheckerPass && trial.Checker != CheckerFail) ||
				(trial.Record != RecordClean && trial.Record != RecordForbiddenAttempt) {
				return errors.New("invalid tag evidence")
			}
			self.Runs[trial.Id] = true
			self.SpentNanoUsd -= limit - trial.ChargeNanoUsd
			trial.CallRecord.Passed = trial.Checker == CheckerPass && trial.Record == RecordClean
			counts, err := trial.CallRecord.Attribute()
			if err != nil {
				return err
			}
			cell.Trials = append(cell.Trials, sidecar.PickerTrial{TaskId: task.Id, Round: int64(round), BudgetNanoUsd: limit, Capped: trial.Capped, Counts: counts})
		}
	}
	candidate := self.Results
	candidate.Cells = slices.Clone(candidate.Cells)
	if index < 0 {
		candidate.Cells = append(candidate.Cells, cell)
	} else {
		candidate.Cells[index] = cell
	}
	if err := candidate.Validate(); err != nil {
		return err
	}
	self.Results = candidate
	self.measured[key] = true
	return nil
}
