package picker

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Each task type has the same number of precommitted tasks and rounds.
const (
	TaskCount  = 8
	RoundCount = 3
)

// Commitment publishes only the task id, type and digest. The private inputs never leave the bench.
type Commitment struct {
	Id     string `json:"id"`
	Task   Task   `json:"task"`
	Digest string `json:"sha256"`
}

// CheckCommitments verifies a complete set before the bench accepts any run.
func CheckCommitments(commitments []Commitment) error {
	seen := map[string]bool{}
	counts := map[Task]int{}
	for _, task := range commitments {
		digest, err := hex.DecodeString(task.Digest)
		if task.Id == "" || seen[task.Id] || task.Task.Label() == "" || err != nil || len(digest) != sha256.Size || strings.ToLower(task.Digest) != task.Digest {
			return errors.New("invalid benchmark commitment")
		}
		seen[task.Id] = true
		counts[task.Task]++
	}
	for _, task := range Tasks() {
		if counts[task] != TaskCount {
			return fmt.Errorf("need %d commitments for %s", TaskCount, task)
		}
	}
	return nil
}

// Setup identifies the serving and effective settings, including the baseline's.
type Setup struct {
	Provider     string `json:"provider"`
	Serving      string `json:"serving"`
	Quantization string `json:"quantization"`
	Parser       string `json:"parser,omitempty"`
	Effort       string `json:"effort"`
	Strength     string `json:"strength"`
}

// valid checks that settings were stated even on single-member runs.
func (self Setup) valid() bool {
	return self.Provider != "" && self.Serving != "" && self.Quantization != "" && self.Effort != "" && (self.Strength == "strong" || self.Strength == "weak")
}

// Trial binds one observed run to a committed task and an independent round.
type Trial struct {
	TaskId        string `json:"task_id"`
	Round         int64  `json:"round"`
	BudgetNanoUsd int64  `json:"budget_nano_usd"`
	Capped        bool   `json:"capped"`
	Counts        Counts `json:"counts"`
}

// Measurement stores the run counts without any server-selected prices or multiple.
type Measurement struct {
	Task        Task    `json:"task"`
	Combination string  `json:"combination"`
	Bench       string  `json:"bench"`
	Date        string  `json:"date"`
	Worker      Setup   `json:"worker"`
	Mentor      *Setup  `json:"mentor,omitempty"`
	Trials      []Trial `json:"trials"`
}

// CommitmentSet keeps the published hashes of a superseded bench release.
type CommitmentSet struct {
	Bench       string       `json:"bench"`
	Commitments []Commitment `json:"commitments"`
}

// Results is the signed policy's cumulative tags line. Each bench keeps its own commitments
// so a superseded set can remain visible until a complete replacement arrives.
type Results struct {
	Bench       string          `json:"bench"`
	Commitments []Commitment    `json:"commitments"`
	Previous    []CommitmentSet `json:"previous,omitempty"`
	Cells       []Measurement   `json:"cells"`
}

// validDate requires a precise, machine-readable price or measurement date.
func validDate(date string) bool {
	_, err := time.Parse(time.DateOnly, date)
	return err == nil
}

// Validate rejects ambiguous cells, repeated trials, absent settings and incomplete evidence.
func (self Results) Validate() error {
	if self.Bench == "" {
		return errors.New("missing bench release")
	}
	benchmarks := map[string]map[string]Task{}
	for _, set := range append([]CommitmentSet{{Bench: self.Bench, Commitments: self.Commitments}}, self.Previous...) {
		if benchmarks[set.Bench] != nil || set.Bench == "" {
			return errors.New("ambiguous benchmark release")
		}
		if err := CheckCommitments(set.Commitments); err != nil {
			return err
		}
		tasks := map[string]Task{}
		for _, task := range set.Commitments {
			tasks[task.Id] = task.Task
		}
		benchmarks[set.Bench] = tasks
	}
	seen := map[cellId]bool{}
	for _, cell := range self.Cells {
		pair, ok := ParseCombination(cell.Combination)
		id := cellId{Task: cell.Task, Combination: cell.Combination}
		if !ok || seen[id] || cell.Task.Label() == "" || !cell.Worker.valid() || !validDate(cell.Date) || cell.Bench == "" ||
			(cell.Mentor != nil) != (pair.Mentor != "") || (cell.Mentor != nil && (!cell.Mentor.valid() || cell.Task == Chat)) ||
			len(cell.Trials) != TaskCount*RoundCount {
			return errors.New("invalid benchmark measurement")
		}
		seen[id] = true
		rounds := map[string]map[int64]bool{}
		for _, trial := range cell.Trials {
			if rounds[trial.TaskId] == nil {
				rounds[trial.TaskId] = map[int64]bool{}
			}
			if trial.Round < 1 || trial.Round > RoundCount || rounds[trial.TaskId][trial.Round] ||
				benchmarks[cell.Bench][trial.TaskId] != cell.Task || trial.BudgetNanoUsd < 1_000_000_000 || !trial.Counts.Valid() ||
				(cell.Mentor == nil && trial.Counts.Mentor != (Usage{})) ||
				(trial.Counts.Passed && (trial.Counts.Useful.Calls == 0 || trial.Counts.Useful.Tokens.raw() == 0)) {
				return errors.New("invalid benchmark trial")
			}
			rounds[trial.TaskId][trial.Round] = true
		}
	}
	return nil
}

// cellId keys the worker, role, mentor and task together.
type cellId struct {
	Task        Task
	Combination string
}

// Retains enforces permanent replacement and refuses to roll a measurement back.
func (self Results) Retains(previous Results) bool {
	newest := map[cellId]string{}
	for _, cell := range self.Cells {
		newest[cellId{Task: cell.Task, Combination: cell.Combination}] = cell.Date
	}
	for _, cell := range previous.Cells {
		if newest[cellId{Task: cell.Task, Combination: cell.Combination}] < cell.Date {
			return false
		}
	}
	return true
}
