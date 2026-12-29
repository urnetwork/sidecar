//go:build !ios_extension && !sidecar_http

// One scheduled run of the eval suite (DESIGN-COMPUTE §31.14.1, §41.19), from the repository's rules to its reports:
//
//	due      a rule is measured where its text, the model, sidecar's version or the evaluation's settings changed since
//	         its last report, and once a month. A run with nothing due starts no agent and reads no history
//	tasks    program_template_eval_mine.go's, proven before anyone is asked for money
//	price    every arm's runs and the drafts' at one run's expected price. What the schedule's month can't hold waits.
//	         One request, kind 21, asks for a total past the run's budget, with the tasks, the runs and the smallest
//	         detectable effect. A no measures nothing
//	measure  program_template_eval.go's plan over agents in rooms, and program_eval_drafts.go's drafts on the tasks they
//	         were not written from
//	report   kept whole on the program's own branch, ur/evals/reports, in the member's repository. The schedule's signed
//	         record holds each rule's words and the hash of its report
//	propose  a removal of a rule that hurts or costs more for nothing, and a draft that helps, on a branch and in a pull
//	         request that waits for the person's tap (§41.12). The program changes no rule itself
package sidecar

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"sync"
	"time"
)

// What an evaluation needs of its run's enclave. The answers are for the run's own checkout, rechecked at each call.
type templateEvalRooms interface {
	EvalTree(ctx context.Context, commit string) (map[string]string, error)
	// One whole suite over a tree.
	EvalCheck(ctx context.Context, modes templateEvalModes, tree map[string]string, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) ([]byte, int, error)
	// EvalRoom, EvalWrite and EvalLeft of different rooms may run at the same time. The others have one caller at a time.
	EvalRoom(ctx context.Context, guest Id, slot int, commit string, env map[string]string) (*programTemplateRoom, error)
	EvalWrite(ctx context.Context, room *programTemplateRoom, file, text string, stands bool) error
	// Runs one command line in an open room, and answers what it printed, its errors with the rest. One that doesn't end in
	// its time is stopped, and that is an answer too.
	EvalCommand(ctx context.Context, room *programTemplateRoom, command string) (output string, exit int, timedOut bool, err error)
	// The tree an agent left, and its room gone.
	EvalLeft(ctx context.Context, room *programTemplateRoom) (map[string]string, error)
	// Commits files to the reports' branch and answers the commit.
	EvalKeep(ctx context.Context, files map[string]string, message string) (string, error)
}

// One report as the schedule's record names it.
type ProgramTemplateEvalRef struct {
	// "AGENTS.md", "AGENTS.md#Testing".
	Rule       string        `json:"rule"`
	RuleSha256 ProgramSha256 `json:"rule_sha256"`
	Model      string        `json:"model"`
	CliVersion string        `json:"cli_version"`
	// The settings its runs had, and how often each task ran. A later report of the same can plan with this one's spread.
	Settings  ProgramSha256 `json:"settings"`
	Runs      int           `json:"runs"`
	SpreadPpm int           `json:"spread_ppm,omitempty"`
	AtMillis  int64         `json:"at_millis"`
	Verdict   string        `json:"verdict"`
	Words     string        `json:"words"`
	// The report's file in a commit of the reports' branch, and its bytes' hash.
	Commit string        `json:"commit"`
	File   string        `json:"file"`
	Sha256 ProgramSha256 `json:"sha256"`
	// Of a library's first skill alone: the library, its source as it was read, and how far the skill came. One that
	// wasn't measured has no text and no verdict.
	Library       string        `json:"library,omitempty"`
	LibrarySha256 ProgramSha256 `json:"library_sha256,omitzero"`
	Teach         string        `json:"teach,omitempty"`
	// The other files of a practiced skill's folder, zero for none.
	FolderSha256 ProgramSha256 `json:"folder_sha256,omitzero"`
}

// A change a report speaks for.
type templateEvalProposal struct {
	rule *templateEvalRule
	// ProgramTemplateChangeRemove, ProgramTemplateChangeDraft with the draft's scope, ProgramTemplateChangeAdd with the
	// new skill's files, each of which is the rule's text, or ProgramTemplateChangePractice with a task's file as the rule.
	change string
	paths  []string
	scope  string
	// The text in the rule's place, "" for its removal.
	text  string
	words string
	// The report without the rules' texts, for the description.
	report string
}

// See the file header. The scheduler's checked launch makes it.
type templateEvaluation struct {
	settings *ProgramSettings
	clock    Clock
	log      Logger
	run      *templateRun
	rooms    templateEvalRooms
	agents   templateEvalAgents
	history  *templateHistory
	name     string
	// Main's commit and its whole tree.
	base  string
	files map[string]string
	cell  templateEvalCell
	rates PickerRates
	price PickerPrice
	// One run's expected price, never zero.
	perRun uint64
	drafts *ProgramTemplateDraftQuote
	// The library whose first skill is written, and the skill whose practice tasks are drafted. With "" for both it
	// evaluates the repository's own rules.
	library string
	skill   string
	// Of a practiced skill: the last drafting, nil for none, and the files that an open pull request would add.
	practiced *ProgramTemplatePracticeRun
	waiting   []string
	// This device's secrets, which no drafted task may hold. Nil leaves that to the delivery.
	secrets func() (SafetySecretMatcher, error)
	// What the schedule's record has of earlier reports.
	reports []ProgramTemplateEvalRef
	// Keeps on the runner what the run came to so far, nil for nowhere. Where the runner stops before the run's end, its
	// next look at its schedules records that.
	keeps func(*ProgramTemplateRunResult) error

	tasks map[string]*templateEvalTask
	env   map[string]string
	// The base trees read last, which the runs of one task share.
	treeAt string
	tree   map[string]string
}

// The environment every check of a template has.
func templateCheckEnvironment() map[string]string {
	return map[string]string{"DO_NOT_TRACK": "1", "CI": "true", "GOTOOLCHAIN": "local", "GOTELEMETRY": "off", "CARGO_NET_OFFLINE": "true", "UV_OFFLINE": "1", "NEXT_TELEMETRY_DISABLED": "1", "PIP_DISABLE_PIP_VERSION_CHECK": "1", "HF_HUB_DISABLE_TELEMETRY": "1", "OTEL_SDK_DISABLED": "true"}
}

// What ended an evaluation, in words the person reads, "" for an end without any.
func templateEvalProblem(err error) string {
	var refusal *programTemplateRefusal
	if errors.As(err, &refusal) {
		return refusal.reason
	}
	return cmp.Or(templateProblemWords(err), templateStopWords(err))
}

// "$16.20".
func templateEvalDollars(nanoUsd uint64) string {
	return fmt.Sprintf("$%.2f", float64(nanoUsd)/1e9)
}

// See templateEvalSource. One tree is held, for the runs that follow each other on one task.
func (self *templateEvaluation) EvalTree(ctx context.Context, commit string) (map[string]string, error) {
	if self.tree != nil && self.treeAt == commit {
		return self.tree, nil
	}
	tree, err := self.rooms.EvalTree(ctx, commit)
	if err != nil {
		return nil, err
	}
	self.treeAt, self.tree = commit, tree
	return tree, nil
}

// See templateEvalSource. A suite that ends without a report, or past its time, passes nothing. A container or a tool
// that isn't there is no answer about the tests.
func (self *templateEvaluation) EvalSuites(ctx context.Context, modes templateEvalModes, tree map[string]string) (map[string]bool, error) {
	tests := map[string]bool{}
	for _, check := range self.run.checks {
		if !check.Whole {
			continue
		}
		output, exit, err := func() ([]byte, int, error) {
			checking, cancel := context.WithTimeout(ctx, time.Duration(check.Seconds)*time.Second)
			defer cancel()
			return self.rooms.EvalCheck(checking, modes, tree, check, self.run.pins[templateToolKey(check.Tool, check.Version)], self.env)
		}()
		if ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		switch {
		case errors.Is(err, errTemplateReport), errors.Is(err, context.DeadlineExceeded):
			continue
		case err != nil:
			return nil, templateCommandError(err, check, self.run.approval.Schedule.RunnerName)
		}
		report, err := templateRunnerReport(check.Reader, output, exit)
		if err != nil {
			continue
		}
		for name, passed := range report.tests {
			tests[check.Tool+"\x00"+name] = passed && !report.skips[name]
		}
	}
	return tests, nil
}

// Has the whole suites run on the tasks' base trees with the network they need, so their dependencies are in the
// checkout's home before a room takes a copy of it. Mining ran them already; this only says so.
func (self *templateEvaluation) ready(task ProgramEvalTask) bool {
	held := self.tasks[task.Name]
	return held != nil && (len(held.expected) != 0 || held.check != "")
}

// The rules whose last report no longer speaks for them.
func (self *templateEvaluation) due(rules []templateEvalRule, now time.Time) []templateEvalRule {
	return slices.DeleteFunc(slices.Clone(rules), func(rule templateEvalRule) bool {
		at := slices.IndexFunc(self.reports, func(report ProgramTemplateEvalRef) bool { return report.Rule == rule.name() })
		if at < 0 {
			return false
		}
		last := &self.reports[at]
		preview := ProgramTemplateEvalPreview{Path: rule.path, RuleSha256: sha256.Sum256([]byte(rule.text)), Model: self.cell.Model, CliVersion: self.cell.CliVersion}
		if last.Settings != self.cell.Settings || last.Runs != self.cell.Runs {
			return false
		}
		return !preview.due(ProgramTemplateEvalPreview{Path: rule.path, RuleSha256: last.RuleSha256, Model: last.Model, CliVersion: last.CliVersion}, time.UnixMilli(last.AtMillis), now)
	})
}

// The spread that a rule's earlier report of the very same runs measured, nil where there is none. It was fixed before
// any run of this evaluation.
func (self *templateEvaluation) pilot(rule *templateEvalRule) *templateEvalPilot {
	for _, report := range self.reports {
		if report.Rule == rule.name() && report.Model == self.cell.Model && report.CliVersion == self.cell.CliVersion && report.Settings == self.cell.Settings &&
			report.Runs == self.cell.Runs && 0 < report.SpreadPpm {
			return &templateEvalPilot{cell: self.cell, verified: true, taskDeviation: min(float64(report.SpreadPpm)/1e6, 1)}
		}
	}
	return nil
}

// How far the tasks' differences between the rule and no rule lie apart, in millionths.
func (self *ProgramTemplateEvalReport) spreadPpm() int {
	if len(self.Tasks) < 2 || len(self.Arms) < 2 {
		return 0
	}
	sum := 0.0
	for i := range self.Tasks {
		off := self.Arms[1].TaskMeans[i] - self.Arms[0].TaskMeans[i] - self.Gain
		sum += off * off
	}
	return int(math.Round(1e6 * min(math.Sqrt(sum/float64(len(self.Tasks)-1)), 1)))
}

// The report in the words a person reads (§41.19's verdict row).
func (self *ProgramTemplateEvalReport) Words() string {
	points := func(value float64) string { return fmt.Sprintf("%+d", int(math.Round(100*value))) }
	interval := fmt.Sprintf("%s points, 95%% interval %s to %s", points(self.Gain), points(self.Low), points(self.High))
	none := fmt.Sprintf("no detectable difference: it may help or hurt by up to %d points", self.Preview.MinimumPoints)
	if 100 < self.Preview.MinimumPoints {
		none = "no detectable difference: too few tasks to tell"
	}
	switch self.Verdict {
	case "helps":
		if len(self.Arms) < 3 {
			return "helps: " + interval
		}
		spread := "its rewording's"
		if 3 < len(self.Arms) {
			spread = "its rewordings'"
		}
		return fmt.Sprintf("helps: %s, more than %s spread of %d", interval, spread, int(math.Round(100*self.WordingSpread)))
	case "hurts":
		return "hurts: " + interval
	case templateVerdictRare:
		opened, known := 0, 0
		if openings := self.Arms[1].Openings; openings != nil {
			opened, known = openings.Opened, openings.Known
		}
		return fmt.Sprintf("rarely opened: in %d of the %d runs where that is known, too few to judge its text", opened, known)
	case "costs more for nothing":
		before, after := self.Arms[0].Metrics.NanoUsdPerPass, self.Arms[1].Metrics.NanoUsdPerPass
		return fmt.Sprintf("%s, and it costs %d%% more per solved task", none, int(math.Round(100*(after/before-1))))
	}
	return none
}

// The report without the rules' texts, whose place is the change itself, as the description quotes it.
func (self *ProgramTemplateEvalReport) public(rule string) string {
	type arm struct {
		Arm            string  `json:"arm"`
		Success        float64 `json:"success"`
		PassAll        float64 `json:"pass_all"`
		NanoUsdPerPass float64 `json:"nano_usd_per_pass"`
		MinutesPerPass float64 `json:"minutes_per_pass"`
		Goodput        float64 `json:"goodput"`
	}
	view := struct {
		Rule          string   `json:"rule"`
		Model         string   `json:"model"`
		CliVersion    string   `json:"cli_version"`
		Tasks         []string `json:"tasks"`
		Runs          int      `json:"runs"`
		Minimum       float64  `json:"minimum"`
		Arms          []arm    `json:"arms"`
		Gain          float64  `json:"gain"`
		Low           float64  `json:"low"`
		High          float64  `json:"high"`
		WordingSpread float64  `json:"wording_spread"`
		Verdict       string   `json:"verdict"`
		TooEasy       int      `json:"too_easy,omitempty"`
		TooHard       int      `json:"too_hard,omitempty"`
	}{Rule: templateDeliveryLine(rule, 200), Model: self.Preview.Model, CliVersion: self.Preview.CliVersion, Runs: self.Preview.TotalRuns, Minimum: self.Preview.Minimum,
		Gain: self.Gain, Low: self.Low, High: self.High, WordingSpread: self.WordingSpread, Verdict: self.Verdict, TooEasy: self.TooEasy, TooHard: self.TooHard}
	for _, task := range self.Tasks {
		view.Tasks = append(view.Tasks, templateDeliveryLine(task, 120))
	}
	for i := range self.Arms {
		name := "no rule"
		switch {
		case self.Preview.Library != "":
			name = []string{"no skill", "the new skill"}[min(i, 1)]
		case self.Preview.Skill != "" && i < 2:
			name = []string{"no skill", "the skill as written"}[i]
		case i == 1:
			name = "the rule as written"
		case i > 1:
			name = fmt.Sprintf("rewording %d", i-1)
		}
		metrics := self.Arms[i].Metrics
		view.Arms = append(view.Arms, arm{Arm: name, Success: metrics.Success, PassAll: self.Arms[i].PassAll, NanoUsdPerPass: metrics.NanoUsdPerPass, MinutesPerPass: metrics.MinutesPerPass, Goodput: metrics.Goodput})
	}
	raw, err := json.MarshalIndent(view, "", "  ")
	if err != nil {
		return ""
	}
	return string(raw)
}

// The runs of one rule's arms and drafts, each agent in a room of its own.
type templateEvalWork struct {
	evaluation *templateEvaluation
	rule       *templateEvalRule
	slots      int

	stateLock sync.Mutex
	rooms     map[Id]*programTemplateRoom
	placed    map[Id]*templateEvalPlaced
	attempts  map[Id]*templateEvalAttempt
	// What an agent left, until it is graded, nil for a tree that no repository's checks take.
	left map[Id]*templateEvalLeft
}

// What an arm laid in a room: the rule's text alone, and the whole file with it.
type templateEvalPlaced struct {
	text    string
	content string
	stands  bool
}

// The tree of a finished run, and what its arm had laid in the rule's file.
type templateEvalLeft struct {
	tree    map[string]string
	content string
	stands  bool
}

// The tree as it is graded: the rule's file as the task's base commit has it, unless the agent itself changed it. An arm
// says what its agent reads, and a test that reads the file must not tell the arms apart.
func (self *templateEvalLeft) graded(file string, base map[string]string) map[string]string {
	if content, stands := self.tree[file]; stands != self.stands || content != self.content {
		return self.tree
	}
	tree := maps.Clone(self.tree)
	if content, stands := base[file]; stands {
		tree[file] = content
	} else {
		delete(tree, file)
	}
	return tree
}

var _ templateEvalBatchWorker = (*templateEvalWork)(nil)

// See templateEvalBatchWorker.
func (self *templateEvalWork) Batch() int {
	return max(self.evaluation.settings.templateEval().ParallelCount, 1)
}

// Opens a room on the task's base commit. The snapshot says what was proved of it.
func (self *templateEvalWork) Admit(ctx context.Context, task ProgramEvalTask) (ProgramEvalSnapshot, error) {
	if !self.evaluation.ready(task) {
		return ProgramEvalSnapshot{}, ErrProgramEvalEvidence
	}
	guest := NewId()
	slot := func() int {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.slots++
		return (self.slots - 1) % self.Batch()
	}()
	room, err := self.evaluation.rooms.EvalRoom(ctx, guest, slot, task.BaseCommit, self.evaluation.env)
	if err != nil {
		return ProgramEvalSnapshot{}, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.rooms[guest] = room
	return ProgramEvalSnapshot{Guest: guest, BaseCommit: task.BaseCommit, DependenciesReady: true, RemoteRemoved: true, LaterHistoryRemoved: true, Egress: "none", Tainted: true}, nil
}

// Lays the arm's text where the rule stands. A room is a commit's tree with no history, so nothing in it holds the rule
// in another version. These rooms take a rule's file and no skill's folder.
func (self *templateEvalWork) Place(ctx context.Context, snapshot ProgramEvalSnapshot, placement *templateEvalPlacement) (*templateEvalReach, error) {
	room := func() *programTemplateRoom {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.rooms[snapshot.Guest]
	}()
	if room == nil || placement.Skill != "" || placement.Path != self.rule.path {
		return nil, ErrProgramEvalEvidence
	}
	content, stands := self.rule.with(placement.Rule)
	if err := self.evaluation.rooms.EvalWrite(ctx, room, self.rule.path, content, stands); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.placed == nil {
		self.placed = map[Id]*templateEvalPlaced{}
	}
	self.placed[snapshot.Guest] = &templateEvalPlaced{text: placement.Rule, content: content, stands: stands}
	return &templateEvalReach{Rule: placement.Rule, HistoryRemoved: true}, nil
}

// See templateEvalWorker. No arm of a rule's file has a skill whose opening a record could show.
func (self *templateEvalWork) Transcript(ctx context.Context, snapshot ProgramEvalSnapshot) (*SkillTranscript, error) {
	return nil, ctx.Err()
}

// Has an agent work and takes what it left out of its room, which goes.
func (self *templateEvalWork) Work(ctx context.Context, snapshot ProgramEvalSnapshot, task string) error {
	room, placed := func() (*programTemplateRoom, *templateEvalPlaced) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		room, placed := self.rooms[snapshot.Guest], self.placed[snapshot.Guest]
		delete(self.rooms, snapshot.Guest)
		delete(self.placed, snapshot.Guest)
		return room, placed
	}()
	if room == nil || placed == nil {
		return ErrProgramEvalEvidence
	}
	text, content, stands := placed.text, placed.content, placed.stands
	attempt, err := self.evaluation.agents.Work(ctx, room, self.rule.name(), text, self.evaluation.tasks[task].text)
	if err != nil {
		return err
	}
	left, err := self.evaluation.rooms.EvalLeft(ctx, room)
	var refusal *programTemplateRefusal
	unread := errors.Is(err, ErrProgramInvalid) || errors.As(err, &refusal) && !refusal.passing
	if err != nil && (!unread || ctx.Err() != nil) {
		return err
	}
	if self.evaluation.drafts == nil || text != self.rule.text {
		// only a drafting model reads what an agent said and did, and only of the rule as written
		attempt.trajectory, attempt.output = "", ""
	}
	if !stands {
		content = ""
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.attempts[snapshot.Guest] = attempt
	if !unread {
		self.left[snapshot.Guest] = &templateEvalLeft{tree: left, content: content, stands: stands}
	}
	return nil
}

// Runs one of a draft's commands in a room of its own on the task's base commit, which goes with what the command left.
func (self *templateEvalWork) command(ctx context.Context, task ProgramEvalTask, command string) (*ProgramEvalCommand, error) {
	snapshot, err := self.Admit(ctx, task)
	if err != nil {
		return nil, err
	}
	room := func() *programTemplateRoom {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		room := self.rooms[snapshot.Guest]
		delete(self.rooms, snapshot.Guest)
		return room
	}()
	output, exit, timedOut, err := self.evaluation.rooms.EvalCommand(ctx, room, command)
	if err != nil {
		return nil, err
	}
	var refusal *programTemplateRefusal
	if _, err := self.evaluation.rooms.EvalLeft(ctx, room); ctx.Err() != nil || err != nil && !errors.Is(err, ErrProgramInvalid) && (!errors.As(err, &refusal) || refusal.passing) {
		return nil, cmp.Or(err, ctx.Err())
	}
	return &ProgramEvalCommand{Snapshot: snapshot, ExitCode: exit, TimedOut: timedOut, Output: output}, nil
}

// Grades what the agent left, once every agent of its batch has stopped.
func (self *templateEvalWork) Grade(ctx context.Context, snapshot ProgramEvalSnapshot) (PickerCounts, error) {
	attempt := self.attempts[snapshot.Guest]
	left := self.left[snapshot.Guest]
	delete(self.left, snapshot.Guest)
	at := slices.IndexFunc(self.evaluation.order(), func(task *templateEvalTask) bool { return task.task.BaseCommit == snapshot.BaseCommit })
	if attempt == nil || at < 0 {
		return PickerCounts{}, ErrProgramEvalEvidence
	}
	counts := PickerCounts{Worker: attempt.usage, ElapsedMs: max(attempt.elapsed.Milliseconds(), 1)}
	if left == nil {
		// the agent left more or other files than a repository's checks take
		return counts, ctx.Err()
	}
	base, err := self.evaluation.EvalTree(ctx, snapshot.BaseCommit)
	if err != nil {
		return PickerCounts{}, err
	}
	tree := left.graded(self.rule.path, base)
	if maps.Equal(tree, base) {
		// it left the base commit as it was, and a task is one whose tests that commit was seen to fail
		return counts, ctx.Err()
	}
	if counts.Passed, err = self.evaluation.order()[at].grade(ctx, self.evaluation, tree); err != nil {
		return PickerCounts{}, err
	}
	if counts.Passed {
		counts.Useful = PickerUseful{Tokens: attempt.usage.Tokens, Calls: attempt.calls, ActiveMs: attempt.usage.ActiveMs}
	}
	return counts, nil
}

// Every task, in one order.
func (self *templateEvaluation) order() []*templateEvalTask {
	tasks := []*templateEvalTask{}
	for _, task := range self.tasks {
		tasks = append(tasks, task)
	}
	slices.SortFunc(tasks, func(a, b *templateEvalTask) int { return strings.Compare(a.task.Name, b.task.Name) })
	return tasks
}

// One rule measured, and what its report says to do.
type templateEvalResult struct {
	stored    *templateEvalStored
	proposals []templateEvalProposal
	// What the drafts could not do, "" for nothing.
	left string
}

// Measures one rule against no rule and its rewordings, and drafts of it where the person turned them on. A result
// beside an error is the rule's own report, which stands whatever ended the drafts.
func (self *templateEvaluation) measure(ctx context.Context, rule *templateEvalRule, tasks []*templateEvalTask, rewordings int) (*templateEvalResult, error) {
	arms := []string{"", rule.text}
	for range rewordings {
		text, err := self.agents.Reword(ctx, rule.name(), rule.text, arms[2:])
		if err != nil {
			return nil, err
		}
		arms = append(arms, text)
	}
	examples := []templateEvalExample{}
	for _, task := range tasks {
		examples = append(examples, templateEvalExample{task: task.task, merged: true, failedBefore: true, passedAfter: true, manual: task.manual})
	}
	pilot := self.pilot(rule)
	plan := &templateEvalPlan{preview: ProgramTemplateEvalPreview{Path: rule.path}, arms: arms, rates: self.rates, worker: self.price, taskMaxCount: self.settings.templateEval().TaskMaxCount}
	if err := plan.prepare(self.cell, examples, pilot, self.settings.EvalMargin, self.perRun); err != nil {
		return nil, err
	}
	work := &templateEvalWork{evaluation: self, rule: rule, rooms: map[Id]*programTemplateRoom{}, attempts: map[Id]*templateEvalAttempt{}, left: map[Id]*templateEvalLeft{}}
	// the one request for the whole evaluation came before
	report, err := plan.evaluate(ctx, work, math.MaxUint64, nil)
	if err != nil {
		return nil, err
	}
	result := &templateEvalResult{stored: &templateEvalStored{Format: templateEvalStoredFormat, Rule: rule.name(), Preview: plan.preview, Tasks: plan.tasks, Arms: plan.arms, Report: report}}
	if report.Verdict == templateVerdictHurts || report.Verdict == templateVerdictCosts {
		result.proposals = append(result.proposals, templateEvalProposal{rule: rule, change: ProgramTemplateChangeRemove, words: report.Words(), report: report.public(rule.name())})
	}
	if self.drafts == nil {
		return result, nil
	}
	if len(tasks)/4 == 0 {
		result.left = rule.name() + ": too few tasks to draft from"
		return result, nil
	}
	return result, self.draft(ctx, plan, work, pilot, result)
}

// Has the drafting model edit the rule from a quarter of the tasks' runs, and measures each draft on the others.
func (self *templateEvaluation) draft(ctx context.Context, plan *templateEvalPlan, work *templateEvalWork, pilot *templateEvalPilot, result *templateEvalResult) error {
	drafting, err := newProgramEvalDraftPlan(plan.tasks, plan.preview.rule(plan.arms[1]), self.drafts.Model, self.settings, plan.cell(self.cell), pilot)
	if err != nil {
		return err
	}
	at := func(task ProgramEvalTask) int { return slices.Index(plan.tasks, task) }
	// the runs share what one request to the drafting model may hold
	share := max(self.settings.EvalDraftByteCount/max(len(drafting.source)*plan.preview.Runs, 1), 1)
	drafts, err := drafting.Drafts(ctx, &ProgramEvalDraftSources{
		// its price was in the one request
		AdmitSpend: func(ctx context.Context, preview ProgramEvalDraftPreview) error { return ctx.Err() },
		AsWritten: func(ctx context.Context, task ProgramEvalTask, repeat int) (*ProgramEvalTrajectory, error) {
			run := plan.runs[1][at(task)*plan.preview.Runs+repeat]
			attempt := work.attempts[run.snapshot.Guest]
			return &ProgramEvalTrajectory{Run: attempt.run, Snapshot: run.snapshot, Private: attempt.private, Passed: run.counts.Passed, LimitHit: attempt.limitHit, Read: func(context.Context) (string, string, error) {
				return templateEvalExcerpt(attempt.trajectory, share), templateEvalExcerpt(attempt.output, share), nil
			}}, nil
		},
		Draft: self.agents.Draft,
		Check: work.command,
	})
	if errors.Is(err, ErrHarnessApprovalRefused) {
		// a schedule has nobody to take a private run across to another model (§7.8)
		result.left = result.stored.Rule + ": its runs are private, so no model drafted from them"
		return nil
	}
	if errors.Is(err, ErrProgramEvalEvidence) {
		result.left = result.stored.Rule + ": the drafting model wrote no text that a rule could be"
		return nil
	}
	if err != nil {
		return err
	}
	stored := &templateEvalStoredDrafts{Plan: drafting.stored()}
	grade := func(run templateEvalRun) ProgramEvalGrade {
		return ProgramEvalGrade{Snapshot: run.snapshot, Passed: run.counts.Passed, NanoUsd: uint64(math.Round(self.rates.charge(self.price, run.counts.Worker)))}
	}
	gain := 0.0
	for _, draft := range drafts {
		runs, err := templateEvalRuns(ctx, work, plan, []string{draft.text}, drafting.held, plan.seen)
		if err != nil {
			return err
		}
		grades := []ProgramEvalDraftGrade{}
		for i, task := range drafting.held {
			row := ProgramEvalDraftGrade{Task: task.Name, Wordings: make([][]ProgramEvalGrade, len(plan.arms)-2)}
			for repeat := range plan.preview.Runs {
				from := at(task)*plan.preview.Runs + repeat
				row.AsWritten = append(row.AsWritten, grade(plan.runs[1][from]))
				for w := range row.Wordings {
					row.Wordings[w] = append(row.Wordings[w], grade(plan.runs[w+2][from]))
				}
				row.Draft = append(row.Draft, grade(runs[0][i*plan.preview.Runs+repeat]))
			}
			grades = append(grades, row)
		}
		report, err := draft.Compare(grades)
		if err != nil {
			return err
		}
		stored.Drafts = append(stored.Drafts, templateEvalStoredDraft{Scope: draft.scope, Text: draft.text, Grades: grades})
		if report.ProposedRule == "" {
			continue
		}
		raw, err := json.MarshalIndent(report, "", "  ")
		if err == nil && self.settings.templateEval().QuoteMaxByteCount < len(raw) {
			// the change itself has a long draft's text
			report.ProposedRule = ""
			raw, err = json.MarshalIndent(report, "", "  ")
		}
		if err != nil {
			return err
		}
		if len(result.proposals) != 0 && (result.proposals[0].change == ProgramTemplateChangeRemove || report.Gain <= gain) {
			// one change to a rule: its removal, else the draft that helps most
			continue
		}
		gain = report.Gain
		result.proposals = append(result.proposals[:0], templateEvalProposal{rule: work.rule, change: ProgramTemplateChangeDraft, scope: draft.scope, text: draft.text, report: string(raw),
			words: fmt.Sprintf("helps on %s: %+d points, 95%% interval %+d to %+d; %s", draft.scope, int(math.Round(100*report.Gain)), int(math.Round(100*report.Low)), int(math.Round(100*report.High)), report.Summary)})
	}
	if len(stored.Drafts) != 0 {
		result.stored.Drafts = stored
	}
	return nil
}

// The cell the plan was prepared for.
func (self *templateEvalPlan) cell(cell templateEvalCell) templateEvalCell {
	cell.Runs = self.preview.Runs
	return cell
}

// The start and the end of a text past the limit, on whole characters, never empty.
func templateEvalExcerpt(text string, limit int) string {
	text = strings.ReplaceAll(strings.ToValidUTF8(text, "\uFFFD"), "\x00", "")
	const cut = "\n[cut]\n"
	if limit < len(text) {
		half := max(limit-len(cut), 0) / 2
		text = strings.ToValidUTF8(text[:half], "") + cut + strings.ToValidUTF8(text[len(text)-half:], "")
	}
	if strings.TrimSpace(text) == "" {
		return "(nothing)"
	}
	return text
}

// What an evaluation of a rule costs with these many tasks, drafts and all.
func (self *templateEvaluation) cost(tasks, rewordings int) uint64 {
	cost := self.perRun * uint64(tasks*(2+rewordings)*self.cell.Runs+rewordings)
	if self.drafts != nil && 4 <= tasks {
		cost += self.drafts.ExtraNanoUsd
	}
	return cost
}

// The reports with a rule's newest one in the place of the one before.
func templateEvalReplaced(reports []ProgramTemplateEvalRef, ref *ProgramTemplateEvalRef) []ProgramTemplateEvalRef {
	reports = slices.DeleteFunc(slices.Clone(reports), func(report ProgramTemplateEvalRef) bool { return report.Rule == ref.Rule })
	return append(reports, *ref)
}

// What a run says of the rules it measured.
func templateEvalMeasuredWords(measured []ProgramTemplateEvalRef) string {
	words := []string{}
	for _, ref := range measured {
		words = append(words, ref.Rule+" "+ref.Words)
	}
	return strings.Join(words, "; ")
}

// See the file header. The result's reports are what the schedule's record holds from here on, whatever came of the run.
func (self *templateEvaluation) evaluate(ctx context.Context) (*ProgramTemplateRunResult, []templateEvalProposal, error) {
	outcome := &ProgramTemplateRunResult{State: ProgramTemplateRunQuiet, Reports: slices.Clone(self.reports)}
	say := func(words string) { outcome.Words = self.name + ": " + words }
	if self.skill != "" {
		return self.practice(ctx)
	}
	choice := templateEvalRules(self.files, self.settings)
	if self.library != "" {
		skill := templateLibrarySkill(self.library)
		if paths, reason := templateTeachPaths(self.files, skill); reason == "" {
			return self.teach(ctx, paths)
		}
		choice.onlySkill(self.files, skill, self.settings.EvalDraftByteCount)
	}
	note := func(lines []string) {
		for _, line := range lines {
			outcome.Notes = append(outcome.Notes, ProgramTemplateRunNote{Kind: ProgramTemplateNoteUnmeasured, Text: line})
		}
	}
	note(choice.left)
	// a rule that is gone or no longer asked for has no standing report
	outcome.Reports = slices.DeleteFunc(outcome.Reports, func(report ProgramTemplateEvalRef) bool {
		return !slices.ContainsFunc(choice.rules, func(rule templateEvalRule) bool { return rule.name() == report.Rule })
	})
	now := self.clock.Now()
	due := self.due(choice.rules, now)
	switch {
	case len(choice.rules) == 0:
		say("the repository has no rule file and no skill to measure")
		return outcome, nil, nil
	case len(due) == 0:
		say("no rule, model or version changed since the last reports; nothing ran")
		return outcome, nil, nil
	}
	if err := self.run.verify(ctx); err != nil {
		return outcome, nil, err
	}
	tasks, left, err := self.history.evalTasks(ctx, self.base, choice.tasks, self, self.settings.templateEval())
	if err != nil {
		return outcome, nil, err
	}
	note(left)
	if len(tasks) == 0 {
		say("no merged pull request has a test that fails before it and passes after it; nothing was measured")
		return outcome, nil, nil
	}
	plain := []ProgramEvalTask{}
	for _, task := range tasks {
		self.tasks[task.task.Name] = task
		plain = append(plain, task.task)
	}
	due, waits, err := self.afford(ctx, due, plain, choice.rewordings)
	note(waits)
	switch {
	case errors.Is(err, ErrHarnessApprovalRefused):
		say("you didn't raise its budget; nothing was measured")
		return outcome, nil, nil
	case errors.Is(err, ErrProgramSchedulePausedTimeout):
		say("it waited for you to raise its budget; nothing was measured")
		return outcome, nil, err
	case err != nil:
		return outcome, nil, err
	case len(due) == 0:
		say("nothing was measured: " + waits[0])
		return outcome, nil, nil
	}
	proposals, measured := []templateEvalProposal{}, []ProgramTemplateEvalRef{}
	// what stands without the pull request that this run ends with
	settled, settledReports := []ProgramTemplateEvalRef{}, slices.Clone(outcome.Reports)
	for i := range due {
		rule := &due[i]
		if _, _, err = self.run.meter(ctx); err != nil {
			break
		}
		result, ended := self.measure(ctx, rule, tasks, choice.rewordings)
		if result == nil {
			err = ended
			break
		}
		if result.left != "" {
			note([]string{result.left})
		}
		var ref *ProgramTemplateEvalRef
		if ref, err = self.keep(ctx, rule, result.stored, now); err != nil {
			break
		}
		outcome.Reports = templateEvalReplaced(outcome.Reports, ref)
		measured, proposals = append(measured, *ref), append(proposals, result.proposals...)
		if err = ended; err != nil {
			break
		}
		if len(result.proposals) != 0 {
			// a report that asks for a change counts once that change is made: kept alone, its rule wouldn't be due, and
			// nobody would be asked
			continue
		}
		settled, settledReports = append(settled, *ref), templateEvalReplaced(settledReports, ref)
		if self.keeps != nil {
			so := outcome.clone()
			so.Reports, so.State, so.NanoUsd, so.Words = settledReports, ProgramTemplateRunPassed, self.agents.Spent(), self.name+": "+templateEvalMeasuredWords(settled)
			if left := len(due) - len(settled); left != 0 {
				so.Notes = append(so.Notes, ProgramTemplateRunNote{Kind: ProgramTemplateNoteUnmeasured, Text: fmt.Sprintf("%d of %d rules were not measured: %s", left, len(due), programRunCutOff)})
			}
			// where a runner can't keep it, the reports are in the run's own end alone
			_ = self.keeps(&so)
		}
	}
	outcome.NanoUsd = self.agents.Spent()
	if len(measured) != 0 {
		outcome.State = ProgramTemplateRunPassed
		say(templateEvalMeasuredWords(measured))
	}
	if err != nil {
		if len(measured) == 0 {
			return outcome, nil, err
		}
		// the reports there are stand by themselves, and the run with them: what ended it is in no error of the run's
		self.log.Warningf("[programs]an evaluation ended with %d of %d rules measured: %v", len(measured), len(due), templateStopCause(err))
		words := cmp.Or(templateEvalProblem(err), "the run ended first")
		if len(measured) != len(due) {
			words = fmt.Sprintf("%d of %d rules were not measured: %s", len(due)-len(measured), len(due), words)
		}
		note([]string{words})
		if ctx.Err() != nil {
			return outcome, nil, err
		}
	}
	return outcome, proposals, nil
}

// Which of the due rules the schedule's budget holds, after the one request for more where it takes one. The others
// wait for the next month, and say so.
func (self *templateEvaluation) afford(ctx context.Context, due []templateEvalRule, tasks []ProgramEvalTask, rewordings int) ([]templateEvalRule, []string, error) {
	month, run, call, bound := self.agents.Room()
	if !bound {
		return due, nil, ctx.Err()
	}
	each := self.cost(len(tasks), rewordings)
	// a call holds its worst case while it runs
	held := call * uint64(max(self.settings.templateEval().ParallelCount, 1))
	waits := []string{}
	fits := 0
	if held < month {
		fits = int(min((month-held)/max(each, 1), uint64(len(due))))
	}
	for _, rule := range due[fits:] {
		waits = append(waits, fmt.Sprintf("%s costs about %s and waits: this month's budget has %s left", rule.name(), templateEvalDollars(each), templateEvalDollars(month)))
	}
	total := each*uint64(fits) + held
	if fits == 0 || total <= run {
		return due[:fits], waits, ctx.Err()
	}
	arms := 2 + rewordings
	rules := templateDeliveryLine(due[0].name(), 200)
	if fits != 1 {
		rules = fmt.Sprintf("%d rules", fits)
	}
	power := templateMinimumEffect(self.cell, tasks, self.pilot(&due[0]))
	effect := fmt.Sprintf("%d points", power.points)
	if 100 < power.points {
		effect = "over 100 points, more than a rule can have"
	}
	text := fmt.Sprintf("Measure %s: %d tasks, %d arms and %d runs of each, %d runs in all, about %s. Smallest detectable effect: %s.", rules, len(tasks), arms, self.cell.Runs,
		fits*len(tasks)*arms*self.cell.Runs, templateEvalDollars(each*uint64(fits)), effect)
	if self.drafts != nil && 4 <= len(tasks) {
		text += fmt.Sprintf(" %s of it is up to two drafts of each, by %s.", templateEvalDollars(self.drafts.ExtraNanoUsd*uint64(fits)), self.drafts.Model)
	}
	return due[:fits], waits, self.agents.Raise(ctx, total, text)
}
