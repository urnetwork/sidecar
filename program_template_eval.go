//go:build !ios_extension && !sidecar_http

// Paired, clustered rule evaluation over private history (§41.19). The prior,
// plan and margin are fixed before any agent can see a task.
package sidecar

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"maps"
	"math"
	"slices"
	"strings"
	"sync"
	"time"
)

// Provenance for one comparison and any matching independent pilot. Changing
// a model, CLI, settings or repetition count invalidates the planning estimate.
type templateEvalCell struct {
	Family     string
	Model      string
	CliVersion string
	Settings   ProgramSha256
	Runs       int
}

// The private fixture reader verifies the pilot independently of this report.
type templateEvalPilot struct {
	cell          templateEvalCell
	verified      bool
	taskDeviation float64
}

// Only the detector sees the history and hidden checks. Reject an unmerged or
// unproved change before constructing the worker's isolated checkout.
type templateEvalExample struct {
	task         ProgramEvalTask
	merged       bool
	failedBefore bool
	passedAfter  bool
	manual       bool
}

// The preview displays the actual plan before the budget decision.
type ProgramTemplateEvalPreview struct {
	Path             string        `json:"path"`
	RuleSha256       ProgramSha256 `json:"rule_sha256"`
	Model            string        `json:"model"`
	CliVersion       string        `json:"cli_version"`
	Tasks            int           `json:"tasks"`
	Arms             int           `json:"arms"`
	Runs             int           `json:"runs"`
	TotalRuns        int           `json:"total_runs"`
	Margin           float64       `json:"margin"`
	PlannedDeviation float64       `json:"planned_deviation"`
	Minimum          float64       `json:"minimum"`
	MinimumPoints    int           `json:"minimum_points"`
	Conservative     bool          `json:"conservative"`
	PriceNanoUsd     uint64        `json:"price_nano_usd"`
	PublicHistory    bool          `json:"public_history"`
}

// Each worded arm exposes the exact wording it measured, its per-task
// success and pass across every repetition, plus the cost of failed attempts.
type ProgramTemplateEvalArm struct {
	Text      string        `json:"text"`
	Metrics   PickerMetrics `json:"metrics"`
	TaskMeans []float64     `json:"task_means"`
	PassAll   float64       `json:"pass_all"`
}

// The result can propose a reviewed change. It never edits a rule itself.
type ProgramTemplateEvalReport struct {
	Preview       ProgramTemplateEvalPreview `json:"preview"`
	Tasks         []string                   `json:"tasks"`
	Arms          []ProgramTemplateEvalArm   `json:"arms"`
	Gain          float64                    `json:"gain"`
	Low           float64                    `json:"low"`
	High          float64                    `json:"high"`
	WordingSpread float64                    `json:"wording_spread"`
	Verdict       string                     `json:"verdict"`
}

// The task list is frozen before opening any snapshot. Each arm starts from
// the independently resolved base commit, never the agent's previous state.
type templateEvalPlan struct {
	preview ProgramTemplateEvalPreview
	tasks   []ProgramEvalTask
	arms    []string
	rates   PickerRates
	worker  PickerPrice
	mentor  PickerPrice
	// The most mined tasks it takes, 0 for the settings' default.
	taskMaxCount int
	// Set by evaluate: each arm's runs in the tasks' order, and every guest they used.
	runs [][]templateEvalRun
	seen map[Id]bool
}

// The trusted private reader performs grading after the worker has stopped.
// Only the arm and the original task name can enter the worker's input.
type templateEvalWorker interface {
	Admit(context.Context, ProgramEvalTask) (ProgramEvalSnapshot, error)
	Work(context.Context, ProgramEvalSnapshot, string, string) error
	Grade(context.Context, ProgramEvalSnapshot) (PickerCounts, error)
}

// Compute the pre-run threshold on the chosen comparison population. A draft
// plan supplies its held-out tasks only. Its source tasks cannot improve power.
type templateEvalPower struct {
	deviation    float64
	minimum      float64
	points       int
	conservative bool
}

// A matching, independently verified pilot changes the planned deviation.
// Current grades never reach this calculation. Never use a partial cell.
func templateMinimumEffect(cell templateEvalCell, tasks []ProgramEvalTask, pilot *templateEvalPilot) templateEvalPower {
	modules := map[string]int{}
	for _, task := range tasks {
		modules[task.Module]++
	}
	complete := cell.Family != "" && cell.Model != "" && cell.CliVersion != "" && cell.Settings != (ProgramSha256{}) && cell.Runs >= 3
	deviation := 1.0
	conservative := true
	if complete && pilot != nil && pilot.verified && pilot.cell == cell && pilot.taskDeviation > 0 && pilot.taskDeviation <= 1 {
		deviation = pilot.taskDeviation
		conservative = false
	}
	var sum float64
	for _, count := range modules {
		sum += float64(count) * float64(count)
	}
	minimum := 2.8016 * deviation * math.Sqrt(sum) / float64(len(tasks))
	return templateEvalPower{deviation: deviation, minimum: minimum, points: int(math.Ceil(100 * minimum)), conservative: conservative}
}

// Construct a two-sided 95 percent plan at 80 percent power. The source of
// its variance is independent of all current task outcomes.
func (self *templateEvalPlan) prepare(cell templateEvalCell, examples []templateEvalExample, pilot *templateEvalPilot, margin float64, perRun uint64) error {
	if cell.Family == "" || cell.Model == "" || cell.CliVersion == "" || cell.Settings == (ProgramSha256{}) || cell.Runs < 3 || cell.Runs > math.MaxInt/4 ||
		len(self.arms) < 3 || len(self.arms) > 4 || self.arms[0] != "" || len(self.tasks) != 0 || margin < 0 || margin >= 1 || math.IsNaN(margin) ||
		!templatePath(self.preview.Path) || perRun == 0 {
		return ErrProgramEvalEvidence
	}
	seen := map[string]bool{}
	for _, text := range self.arms[1:] {
		trimmed := strings.TrimSpace(text)
		if trimmed == "" || seen[trimmed] {
			return ErrProgramEvalEvidence
		}
		seen[trimmed] = true
	}
	seen = map[string]bool{}
	var tasks []ProgramEvalTask
	mined, limit := 0, cmp.Or(self.taskMaxCount, DefaultProgramTemplateEvalSettings().TaskMaxCount)
	for _, example := range examples {
		if !example.manual {
			if !example.merged || !example.failedBefore || !example.passedAfter || mined >= limit {
				continue
			}
			mined++
		}
		task := example.task
		if task.Module == "" || task.BaseCommit == "" || task.Name == "" || seen[task.Name] {
			return ErrProgramEvalEvidence
		}
		seen[task.Name] = true
		tasks = append(tasks, task)
	}
	if len(tasks) == 0 || len(tasks) > math.MaxInt/len(self.arms)/cell.Runs {
		return ErrProgramEvalEvidence
	}
	total := len(tasks) * len(self.arms) * cell.Runs
	if perRun > math.MaxUint64/uint64(total) {
		return ErrProgramEvalEvidence
	}
	power := templateMinimumEffect(cell, tasks, pilot)
	self.preview.Model = cell.Model
	self.preview.CliVersion = cell.CliVersion
	self.preview.RuleSha256 = sha256.Sum256([]byte(self.arms[1]))
	self.preview.Tasks = len(tasks)
	self.preview.Arms = len(self.arms)
	self.preview.Runs = cell.Runs
	self.preview.TotalRuns = total
	self.preview.Margin = margin
	self.preview.PlannedDeviation = power.deviation
	self.preview.Minimum = power.minimum
	self.preview.MinimumPoints = power.points
	self.preview.Conservative = power.conservative
	self.preview.PriceNanoUsd = perRun * uint64(total)
	self.tasks = tasks
	self.arms = slices.Clone(self.arms)
	return nil
}

// The weekly schedule does nothing when unchanged. A monthly run is due
// even when the exact rule and model selection are unchanged.
func (self ProgramTemplateEvalPreview) due(previous ProgramTemplateEvalPreview, then, now time.Time) bool {
	return self.Path != previous.Path || self.RuleSha256 != previous.RuleSha256 || self.Model != previous.Model || self.CliVersion != previous.CliVersion ||
		then.IsZero() || !now.Before(then.AddDate(0, 1, 0))
}

// A worker that keeps several runs apart at once. Every agent of a batch has stopped before the first is graded, so no
// hidden test is anywhere near one that still works.
type templateEvalBatchWorker interface {
	templateEvalWorker
	Batch() int
}

// One finished run of one arm on one task.
type templateEvalRun struct {
	snapshot ProgramEvalSnapshot
	counts   PickerCounts
}

// Takes the step of every run of a batch at the same time, and answers the first error, which stops the others.
func templateEvalBatch(ctx context.Context, first, last int, step func(ctx context.Context, at int) error) error {
	stepping, stop := context.WithCancel(ctx)
	defer stop()
	errs := make([]error, last-first)
	var steps sync.WaitGroup
	for at := first; at < last; at++ {
		steps.Go(func() {
			if errs[at-first] = step(stepping, at); errs[at-first] != nil {
				stop()
			}
		})
	}
	steps.Wait()
	// the first to fail stopped the others, whose own errors say only that
	var failed error
	for _, err := range errs {
		if err != nil && (failed == nil || errors.Is(failed, context.Canceled)) {
			failed = err
		}
	}
	return failed
}

// Runs every arm on every task the asked times, each from a guest of its own, and answers them by arm, then by task and
// repetition. seen holds the guests already used. The guests of a batch are made at the same time and its agents work
// at the same time, none before every guest of the batch is proved.
func templateEvalRuns(ctx context.Context, worker templateEvalWorker, arms []string, tasks []ProgramEvalTask, repeats int, seen map[Id]bool) ([][]templateEvalRun, error) {
	batch := 1
	if wide, ok := worker.(templateEvalBatchWorker); ok {
		batch = max(wide.Batch(), 1)
	}
	count := len(tasks) * repeats
	runs := make([][]templateEvalRun, len(arms))
	for i := range runs {
		runs[i] = make([]templateEvalRun, count)
	}
	for first := 0; first < len(arms)*count; first += batch {
		last := min(first+batch, len(arms)*count)
		if err := templateEvalBatch(ctx, first, last, func(ctx context.Context, at int) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			var err error
			runs[at/count][at%count].snapshot, err = worker.Admit(ctx, tasks[at%count/repeats])
			return err
		}); err != nil {
			return nil, err
		}
		for at := first; at < last; at++ {
			snapshot := runs[at/count][at%count].snapshot
			if snapshot.Admit(tasks[at%count/repeats]) != nil || seen[snapshot.Guest] {
				return nil, ErrProgramEvalEvidence
			}
			seen[snapshot.Guest] = true
		}
		if err := templateEvalBatch(ctx, first, last, func(ctx context.Context, at int) error {
			return worker.Work(ctx, runs[at/count][at%count].snapshot, tasks[at%count/repeats].Name, arms[at/count])
		}); err != nil {
			return nil, err
		}
		for at := first; at < last; at++ {
			run := &runs[at/count][at%count]
			var err error
			if run.counts, err = worker.Grade(ctx, run.snapshot); err != nil {
				return nil, err
			}
			if !run.counts.Valid() {
				return nil, ErrProgramEvalEvidence
			}
		}
	}
	return runs, nil
}

// A budget excess has one ordinary kind 21 path. The host also enforces the
// actual per-call ceilings, which an estimate or a model cannot increase.
func (self *templateEvalPlan) evaluate(ctx context.Context, worker templateEvalWorker, budget uint64, raise func(context.Context, uint64) error) (*ProgramTemplateEvalReport, error) {
	if len(self.tasks) == 0 || worker == nil || self.preview.TotalRuns != len(self.tasks)*len(self.arms)*self.preview.Runs {
		return nil, ErrProgramEvalEvidence
	}
	if self.preview.PriceNanoUsd > budget {
		if raise == nil {
			return nil, ErrProgramEvalEvidence
		}
		if err := raise(ctx, self.preview.PriceNanoUsd); err != nil {
			return nil, err
		}
	}
	report := &ProgramTemplateEvalReport{Preview: self.preview}
	for _, task := range self.tasks {
		report.Tasks = append(report.Tasks, task.Name)
	}
	self.seen = map[Id]bool{}
	var err error
	if self.runs, err = templateEvalRuns(ctx, worker, self.arms, self.tasks, self.preview.Runs, self.seen); err != nil {
		return nil, err
	}
	for i, text := range self.arms {
		arm := ProgramTemplateEvalArm{Text: text}
		var counts []PickerCounts
		for t := range self.tasks {
			passes := 0
			for _, run := range self.runs[i][t*self.preview.Runs : (t+1)*self.preview.Runs] {
				if run.counts.Passed {
					passes++
				}
				counts = append(counts, run.counts)
			}
			arm.TaskMeans = append(arm.TaskMeans, float64(passes)/float64(self.preview.Runs))
			if passes == self.preview.Runs {
				arm.PassAll++
			}
		}
		arm.PassAll /= float64(len(self.tasks))
		if arm.Metrics, err = self.rates.Score(self.worker, self.mentor, counts); err != nil {
			return nil, err
		}
		report.Arms = append(report.Arms, arm)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	report.cluster(self.tasks)
	return report, nil
}

// Pair task means, then sum centered differences within each module before
// squaring. The denominator is tasks, never individual attempts.
func (self *ProgramTemplateEvalReport) cluster(tasks []ProgramEvalTask) {
	baseline, rule := self.Arms[0], self.Arms[1]
	self.Verdict = "no detectable difference"
	self.Gain = rule.Metrics.Success - baseline.Metrics.Success
	clusters := map[string]float64{}
	for i, task := range tasks {
		clusters[task.Module] += rule.TaskMeans[i] - baseline.TaskMeans[i] - self.Gain
	}
	minimum, maximum := rule.Metrics.Success, rule.Metrics.Success
	for _, arm := range self.Arms[2:] {
		minimum = min(minimum, arm.Metrics.Success)
		maximum = max(maximum, arm.Metrics.Success)
	}
	self.WordingSpread = maximum - minimum
	if len(clusters) < 2 {
		self.Low = -1
		self.High = 1
		return
	}
	var variance float64
	for _, name := range slices.Sorted(maps.Keys(clusters)) {
		variance += clusters[name] * clusters[name]
	}
	half := 1.96 * math.Sqrt(variance*float64(len(clusters))/float64(len(clusters)-1)) / float64(len(tasks))
	self.Low = self.Gain - half
	self.High = self.Gain + half
	if len(tasks) <= 8 || self.Preview.Minimum > 1 {
		return
	}
	switch {
	case self.Low > self.Preview.Margin && self.Gain > self.WordingSpread:
		self.Verdict = "helps"
	case self.High < 0:
		self.Verdict = "hurts"
	case self.Low <= 0 && rule.Metrics.Success > 0 && baseline.Metrics.Success > 0 && rule.Metrics.NanoUsdPerPass > baseline.Metrics.NanoUsdPerPass:
		// a gain that was detected, however small or near its wordings' spread, is something for the money
		self.Verdict = "costs more for nothing"
	}
}
