//go:build !ios_extension && !sidecar_http

// Paired, clustered rule evaluation over private history (§41.19). The prior,
// plan and margin are fixed before any agent can see a task.
package sidecar

import (
	"context"
	"crypto/sha256"
	"fmt"
	"maps"
	"math"
	"path"
	"slices"
	"strings"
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
	// It uses the library that is being taught.
	uses bool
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
	// The skill's name, "" for a rule file, which every run reads. The other files of its folder count as part of it.
	Skill        string        `json:"skill,omitempty"`
	FolderSha256 ProgramSha256 `json:"folder_sha256,omitzero"`
	// Fixed before the run, as the margin is (ProgramSettings.EvalRarelyOpenedBelow).
	RarelyOpenedBelow float64 `json:"rarely_opened_below,omitempty"`
	// The library the skill was written for, "" for a rule or skill the repository had, and its source as it was read.
	Library       string        `json:"library,omitempty"`
	LibrarySha256 ProgramSha256 `json:"library_sha256,omitzero"`
}

// Each worded arm exposes the exact wording it measured, its per-task
// success and pass across every repetition, plus the cost of failed attempts.
type ProgramTemplateEvalArm struct {
	Text      string        `json:"text"`
	Metrics   PickerMetrics `json:"metrics"`
	TaskMeans []float64     `json:"task_means"`
	PassAll   float64       `json:"pass_all"`
	// How often its runs opened the skill. Nil for a rule file and for the runs without the skill.
	Openings *ProgramSkillOpenings `json:"openings,omitempty"`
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
	// The wordings: "" for the arm without, then the rule file's or the SKILL.md's text.
	arms []string
	// A skill's other files, the same in every arm that has it, and the harness whose record says what was opened.
	files  map[string]string
	form   SkillTranscriptForm
	rates  PickerRates
	worker PickerPrice
	mentor PickerPrice
}

// The trusted private reader performs grading after the worker has stopped.
// Only the original task name can enter the worker's input. The arm goes into
// the guest's files, where the agent's harness finds it or doesn't.
type templateEvalWorker interface {
	Admit(context.Context, ProgramEvalTask) (ProgramEvalSnapshot, error)
	// Puts the arm where the harness reads it, takes every other copy away, and reads back what is in the agent's reach.
	Place(context.Context, ProgramEvalSnapshot, *templateEvalPlacement) (*templateEvalReach, error)
	Work(context.Context, ProgramEvalSnapshot, string) error
	// The harness's own record of that run, read inside its guest. Nil where there is none, which leaves the run out of
	// the rate.
	Transcript(context.Context, ProgramEvalSnapshot) (*SkillTranscript, error)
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
	if len(self.arms) < 3 || len(self.arms) > 4 || self.arms[0] != "" || len(self.tasks) != 0 {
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
	tasks, err := templateEvalTasks(examples)
	if err != nil {
		return err
	}
	if err := self.freeze(cell, tasks, pilot, margin, perRun, len(self.arms)*len(tasks)); err != nil {
		return err
	}
	self.preview.RuleSha256 = sha256.Sum256([]byte(self.arms[1]))
	self.preview.Arms = len(self.arms)
	self.arms = slices.Clone(self.arms)
	return nil
}

// The tasks that count: up to 40 merged changes that prove their check, and any the person added.
func templateEvalTasks(examples []templateEvalExample) ([]ProgramEvalTask, error) {
	seen := map[string]bool{}
	var tasks []ProgramEvalTask
	mined := 0
	for _, example := range examples {
		if !example.manual {
			if !example.merged || !example.failedBefore || !example.passedAfter || mined >= templateMinedTaskCount {
				continue
			}
			mined++
		}
		task := example.task
		if task.Module == "" || task.BaseCommit == "" || task.Name == "" || seen[task.Name] {
			return nil, ErrProgramEvalEvidence
		}
		seen[task.Name] = true
		tasks = append(tasks, task)
	}
	return tasks, nil
}

// The most tasks taken from merged changes (§41.19).
const templateMinedTaskCount = 40

// Fixes the tasks a comparison is made on, its margin, and what it may cost. armTaskCount is how many tasks its arms have
// together.
func (self *templateEvalPlan) freeze(cell templateEvalCell, tasks []ProgramEvalTask, pilot *templateEvalPilot, margin float64, perRun uint64, armTaskCount int) error {
	if cell.Family == "" || cell.Model == "" || cell.CliVersion == "" || cell.Settings == (ProgramSha256{}) || cell.Runs < 3 || cell.Runs > math.MaxInt/4 ||
		margin < 0 || margin >= 1 || math.IsNaN(margin) || !templatePath(self.preview.Path) || perRun == 0 ||
		len(tasks) == 0 || armTaskCount < len(tasks) || armTaskCount > math.MaxInt/cell.Runs || !self.checkSkill() {
		return ErrProgramEvalEvidence
	}
	total := armTaskCount * cell.Runs
	if perRun > math.MaxUint64/uint64(total) {
		return ErrProgramEvalEvidence
	}
	power := templateMinimumEffect(cell, tasks, pilot)
	self.preview.Model = cell.Model
	self.preview.CliVersion = cell.CliVersion
	self.preview.Tasks = len(tasks)
	self.preview.Runs = cell.Runs
	self.preview.TotalRuns = total
	self.preview.Margin = margin
	self.preview.PlannedDeviation = power.deviation
	self.preview.Minimum = power.minimum
	self.preview.MinimumPoints = power.points
	self.preview.Conservative = power.conservative
	self.preview.PriceNanoUsd = perRun * uint64(total)
	self.preview.FolderSha256 = templateFolderSha256(self.files)
	self.tasks = tasks
	return nil
}

// A skill needs its own SKILL.md as the path, a record that can show an opening, and a rate to judge it by. A rule file
// has none of these.
func (self *templateEvalPlan) checkSkill() bool {
	below := self.preview.RarelyOpenedBelow
	if self.preview.Skill == "" {
		return len(self.files) == 0 && self.form == "" && below == 0 && self.preview.Library == ""
	}
	for name := range self.files {
		if name == skillFileName || !templatePath(name) {
			return false
		}
	}
	return importSkillName(self.preview.Skill) && path.Base(self.preview.Path) == skillFileName && 0 <= below && below <= 1 &&
		slices.Contains([]SkillTranscriptForm{SkillTranscriptClaude, SkillTranscriptCodex, SkillTranscriptHarness}, self.form)
}

// The files beside a SKILL.md as one digest, zero for none.
func templateFolderSha256(files map[string]string) ProgramSha256 {
	if len(files) == 0 {
		return ProgramSha256{}
	}
	digest := sha256.New()
	for _, name := range slices.Sorted(maps.Keys(files)) {
		fmt.Fprintf(digest, "%d %s %d\n%s", len(name), name, len(files[name]), files[name])
	}
	return ProgramSha256(digest.Sum(nil))
}

// What an arm with this wording puts into the guest.
func (self *templateEvalPlan) placement(text string) *templateEvalPlacement {
	placement := &templateEvalPlacement{Path: self.preview.Path, Skill: self.preview.Skill, Form: self.form}
	switch {
	case placement.Skill == "":
		placement.Rule = text
	case text != "":
		placement.Files = maps.Clone(self.files)
		if placement.Files == nil {
			placement.Files = map[string]string{}
		}
		placement.Files[skillFileName] = text
	}
	return placement
}

// The weekly schedule does nothing when unchanged. A monthly run is due
// even when the exact rule and model selection are unchanged.
func (self ProgramTemplateEvalPreview) due(previous ProgramTemplateEvalPreview, then, now time.Time) bool {
	return self.Path != previous.Path || self.RuleSha256 != previous.RuleSha256 || self.FolderSha256 != previous.FolderSha256 || self.Model != previous.Model || self.CliVersion != previous.CliVersion ||
		then.IsZero() || !now.Before(then.AddDate(0, 1, 0))
}

// A budget excess has one ordinary kind 21 path. The host also enforces the
// actual per-call ceilings, which an estimate or a model cannot increase.
func (self *templateEvalPlan) admitPrice(ctx context.Context, budget uint64, raise func(context.Context, uint64) error) error {
	if self.preview.PriceNanoUsd <= budget {
		return nil
	}
	if raise == nil {
		return ErrProgramEvalEvidence
	}
	return raise(ctx, self.preview.PriceNanoUsd)
}

// Every arm on every task, the arm without first.
func (self *templateEvalPlan) evaluate(ctx context.Context, worker templateEvalWorker, budget uint64, raise func(context.Context, uint64) error) (*ProgramTemplateEvalReport, error) {
	if len(self.tasks) == 0 || worker == nil || self.preview.TotalRuns != len(self.tasks)*len(self.arms)*self.preview.Runs {
		return nil, ErrProgramEvalEvidence
	}
	if err := self.admitPrice(ctx, budget, raise); err != nil {
		return nil, err
	}
	report := &ProgramTemplateEvalReport{Preview: self.preview}
	for _, task := range self.tasks {
		report.Tasks = append(report.Tasks, task.Name)
	}
	guests := map[Id]bool{}
	for _, text := range self.arms {
		arm, err := self.runArm(ctx, worker, text, self.tasks, report.Arms, guests)
		if err != nil {
			return nil, err
		}
		report.Arms = append(report.Arms, *arm)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	report.cluster(self.tasks)
	return report, nil
}

// One arm over some tasks, each run in a guest of its own. before holds the arms already run on the same tasks, the one
// without first.
func (self *templateEvalPlan) runArm(ctx context.Context, worker templateEvalWorker, text string, tasks []ProgramEvalTask, before []ProgramTemplateEvalArm, guests map[Id]bool) (*ProgramTemplateEvalArm, error) {
	arm := &ProgramTemplateEvalArm{Text: text}
	if self.preview.Skill != "" && text != "" {
		arm.Openings = &ProgramSkillOpenings{}
	}
	placement := self.placement(text)
	var runs []PickerCounts
	for _, task := range tasks {
		passes, opened, known, openedPasses := 0, 0, 0, 0
		for range self.preview.Runs {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			counts, opening, err := self.runTask(ctx, worker, placement, task, guests)
			if err != nil {
				return nil, err
			}
			if counts.Passed {
				passes++
			}
			switch opening {
			case SkillOpened:
				known++
				opened++
				if counts.Passed {
					openedPasses++
				}
			case SkillNotOpened:
				known++
			}
			runs = append(runs, counts)
		}
		arm.TaskMeans = append(arm.TaskMeans, float64(passes)/float64(self.preview.Runs))
		if passes == self.preview.Runs {
			arm.PassAll++
		}
		if arm.Openings != nil {
			arm.Openings.add(opened, known, openedPasses)
		}
	}
	arm.PassAll /= float64(len(tasks))
	if arm.Openings != nil {
		if len(before) == 0 || !arm.Openings.sum(self.preview.Runs, before[0].TaskMeans) {
			return nil, ErrProgramEvalEvidence
		}
	}
	metrics, err := self.rates.Score(self.worker, self.mentor, runs)
	if err != nil {
		return nil, err
	}
	arm.Metrics = metrics
	return arm, nil
}

// One run. The opening is "" for a rule file and for a run without the skill.
func (self *templateEvalPlan) runTask(ctx context.Context, worker templateEvalWorker, placement *templateEvalPlacement, task ProgramEvalTask, guests map[Id]bool) (PickerCounts, SkillOpening, error) {
	snapshot, err := worker.Admit(ctx, task)
	if err != nil {
		return PickerCounts{}, "", err
	}
	if snapshot.Admit(task) != nil || guests[snapshot.Guest] {
		return PickerCounts{}, "", ErrProgramEvalEvidence
	}
	guests[snapshot.Guest] = true
	reach, err := worker.Place(ctx, snapshot, placement)
	if err != nil {
		return PickerCounts{}, "", err
	}
	// what the arm without must not find: any wording of the skill
	if err := reach.check(placement, self.arms[1:]); err != nil {
		return PickerCounts{}, "", err
	}
	if err := worker.Work(ctx, snapshot, task.Name); err != nil {
		return PickerCounts{}, "", err
	}
	var opening SkillOpening
	if len(placement.Files) != 0 {
		transcript, err := worker.Transcript(ctx, snapshot)
		if err != nil {
			return PickerCounts{}, "", err
		}
		opening = SkillOpeningNotKnown
		if transcript != nil {
			if transcript.Form != self.form {
				return PickerCounts{}, "", ErrProgramEvalEvidence
			}
			// the placed text decides, whatever the record's reader brought
			read := *transcript
			read.SkillTexts = map[string]string{placement.Skill: placement.Files[skillFileName]}
			opening = read.Opening(placement.Skill)
		}
	}
	counts, err := worker.Grade(ctx, snapshot)
	if err != nil {
		return PickerCounts{}, "", err
	}
	if !counts.Valid() {
		return PickerCounts{}, "", ErrProgramEvalEvidence
	}
	return counts, opening, nil
}

// Pair task means, then sum centered differences within each module before
// squaring. The denominator is tasks, never individual attempts.
func (self *ProgramTemplateEvalReport) cluster(tasks []ProgramEvalTask) {
	baseline, rule := self.Arms[0], self.Arms[1]
	self.Verdict = templateVerdictNone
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
	self.Verdict = templateEvalVerdict(self.Low, self.High, self.Gain, self.Preview.Margin, self.WordingSpread, rule.Openings.rare(self.Preview.RarelyOpenedBelow),
		rule.Metrics.Success > 0 && baseline.Metrics.Success > 0 && rule.Metrics.NanoUsdPerPass > baseline.Metrics.NanoUsdPerPass)
}

// The verdicts, in the words a report carries.
const (
	templateVerdictHelps = "helps"
	templateVerdictHurts = "hurts"
	// a skill opened in too few of its runs to say anything of its text (§54.3)
	templateVerdictRare  = "rarely opened"
	templateVerdictCosts = "costs more for nothing"
	templateVerdictNone  = "no detectable difference"
)

// What an interval means. Only a skill whose runs mostly didn't open it is spared the judgement of its cost, and only
// where nothing else was found.
func templateEvalVerdict(low float64, high float64, gain float64, margin float64, spread float64, rare bool, costsMore bool) string {
	switch {
	case low > margin && gain > spread:
		return templateVerdictHelps
	case high < 0:
		return templateVerdictHurts
	case rare:
		return templateVerdictRare
	case costsMore:
		return templateVerdictCosts
	}
	return templateVerdictNone
}

// How often the runs with a skill opened it. It is kept by task, so that a reader can add it up again, and it never goes
// anywhere the report doesn't.
type ProgramSkillOpenings struct {
	// Of each task's runs, how many opened it, how many are known, and how many of those that opened it passed.
	TaskOpened []int `json:"task_opened"`
	TaskKnown  []int `json:"task_known"`
	TaskPassed []int `json:"task_passed"`
	Opened     int   `json:"opened"`
	Known      int   `json:"known"`
	// Runs whose record was missing, cut or unreadable. They are in no rate.
	NotKnown int `json:"not_known"`
	// The share of passes among the runs that opened it, less that of the same tasks' runs without the skill. The model
	// chose those runs, so this decides nothing. 0 where none opened it.
	Gain float64 `json:"gain"`
}

// Counts one more task: the skills it opened, those it should have, and whether it passed.
func (self *ProgramSkillOpenings) add(opened int, known int, passed int) {
	self.TaskOpened = append(self.TaskOpened, opened)
	self.TaskKnown = append(self.TaskKnown, known)
	self.TaskPassed = append(self.TaskPassed, passed)
}

// Adds the tasks up, for runs of each and the mean of each without the skill. False for counts that can't be.
func (self *ProgramSkillOpenings) sum(runs int, baseline []float64) bool {
	self.Opened, self.Known, self.NotKnown, self.Gain = 0, 0, 0, 0
	if runs <= 0 || len(self.TaskOpened) != len(baseline) || len(self.TaskKnown) != len(baseline) || len(self.TaskPassed) != len(baseline) {
		return false
	}
	var gain float64
	for i, opened := range self.TaskOpened {
		known, passed := self.TaskKnown[i], self.TaskPassed[i]
		if passed < 0 || opened < passed || known < opened || runs < known {
			return false
		}
		self.Opened += opened
		self.Known += known
		self.NotKnown += runs - known
		gain += float64(passed) - float64(opened)*baseline[i]
	}
	if 0 < self.Opened {
		self.Gain = gain / float64(self.Opened)
	}
	return true
}

// Whether the passes among the runs that opened it are possible beside each task's own mean.
func (self *ProgramSkillOpenings) passesFit(runs int, means []float64) bool {
	for i, mean := range means {
		passes := int(math.Round(mean * float64(runs)))
		if passes < self.TaskPassed[i] || runs-passes < self.TaskOpened[i]-self.TaskPassed[i] {
			return false
		}
	}
	return true
}

// Whether the known runs opened it too seldom to judge its text.
func (self *ProgramSkillOpenings) rare(below float64) bool {
	return self != nil && 0 < self.Known && float64(self.Opened) < below*float64(self.Known)
}

// A copy that shares no list with this one.
func (self *ProgramSkillOpenings) clone() *ProgramSkillOpenings {
	if self == nil {
		return nil
	}
	openings := *self
	openings.TaskOpened = slices.Clone(self.TaskOpened)
	openings.TaskKnown = slices.Clone(self.TaskKnown)
	openings.TaskPassed = slices.Clone(self.TaskPassed)
	return &openings
}
