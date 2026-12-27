//go:build !ios_extension && !sidecar_http

// The eval suite's private drafting phase (§§31.14.1 and 41.19). This component has no
// repository writer and no connection to the release search. The template owns its enclave,
// hidden checker, program budget and normal approval path for proposing a pull request.
package sidecar

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"math/big"
	"path"
	"slices"
	"strings"
	"sync/atomic"
	"unicode/utf8"
)

// Reject an unverified run, missing grade or invalid or overlapping task partition.
var ErrProgramEvalEvidence = errors.New("the eval suite cannot verify the draft or its held-out comparison")

// The only task metadata needed for partitioning and clustered uncertainty. Never include
// checker paths, tests, results, credentials or a remote in the model-facing trajectory.
type ProgramEvalTask struct {
	Name       string
	Module     string
	BaseCommit string
}

// An enclave receipt for the worker's snapshot, verified by the template before the first
// model call. Every arm, including the unchanged suite, uses this admission.
type ProgramEvalSnapshot struct {
	Guest               Id
	BaseCommit          string
	DependenciesReady   bool
	RemoteRemoved       bool
	LaterHistoryRemoved bool
	Egress              string
	Tainted             bool
}

// Refuse a task unless its checkout is the specified commit without a way to fetch the answer.
func (self *ProgramEvalSnapshot) Admit(task ProgramEvalTask) error {
	if self == nil || self.Guest == (Id{}) || self.BaseCommit == "" || self.BaseCommit != task.BaseCommit || !self.DependenciesReady || !self.RemoteRemoved || !self.LaterHistoryRemoved || self.Egress != "none" || !self.Tainted {
		return ErrProgramEvalEvidence
	}
	return nil
}

// Admission reads the run and its snapshot first. Open the worker's trajectory and output
// only after a private crossing, where required. Of the grading there is one bit, whether the
// run passed (§54.5): no test, no name of one and nothing a checker printed.
type ProgramEvalTrajectory struct {
	Run      Id
	Snapshot ProgramEvalSnapshot
	Private  bool
	Passed   bool
	// Whether the run ended at its limit of money, time or turns.
	LimitHit bool
	// Whether it opened the skill, "" for a rule file and for a run without the skill.
	Opening SkillOpening
	Read    func(context.Context) (trajectory string, output string, err error)
}

// What is measured and drafted for: a rule file every run reads, or a skill the model opens or doesn't.
type ProgramEvalRule struct {
	// Its path in the repository, a skill's its SKILL.md.
	Path string
	// The skill's name, "" for a rule file.
	Skill string
	Text  string
}

// One request to the drafting model. Every part from outside is fenced.
type ProgramEvalDraftAsk struct {
	Model string
	// What the draft is on, one of the scopes a report names.
	Scope string
	// What the program asks of the model.
	Instructions string
	// The text as it stands, "" for a first skill.
	Rule     string
	Evidence string
}

// What came back: the whole file, and each command its text has an agent run.
type ProgramEvalDraftAnswer struct {
	Text     string
	Commands []string
}

// A draft's command, run once in a snapshot of its own with egress none.
type ProgramEvalCommand struct {
	Snapshot ProgramEvalSnapshot
	ExitCode int
	// It didn't end in its time.
	TimedOut bool
	Output   string
}

// Owner-approved providers. A marked run needs an explicit crossing to the selected drafting
// model. The template binds the labels, disclosures, taint and protocol charges on its calls.
type ProgramEvalDraftSources struct {
	// Check the additional cost using the program's current budget and, if necessary, kind 21.
	AdmitSpend func(context.Context, ProgramEvalDraftPreview) error
	AsWritten  func(context.Context, ProgramEvalTask, int) (*ProgramEvalTrajectory, error)
	Cross      func(context.Context, Id, string) error
	Draft      func(context.Context, *ProgramEvalDraftAsk) (*ProgramEvalDraftAnswer, error)
	// Runs one command of a draft in a fresh snapshot of a practice task, before the draft is measured (§54.5).
	Check func(context.Context, ProgramEvalTask, string) (*ProgramEvalCommand, error)
	// The library's source and documentation, for a first skill alone (§54.6).
	Library func(context.Context) (string, error)
}

// The immutable task partition and predeclared margin used for all drafts of one rule.
type ProgramEvalDraftPlan struct {
	// Reserve the plan before invoking any callback, including when approval is declined.
	used     atomic.Bool
	model    string
	rule     ProgramEvalRule
	settings ProgramSettings
	source   []ProgramEvalTask
	held     []ProgramEvalTask
	power    templateEvalPower
	// Drafts given up because a command in them failed twice, or they broke another rule twice.
	dropped int
}

// A preview counts the added measurement runs before the program requests budget approval.
// The ordinary arms include the as-written source runs, so those are never charged twice.
type ProgramEvalDraftPreview struct {
	PlannedDeviation float64  `json:"plannedDeviation"`
	Minimum          float64  `json:"minimum"`
	MinimumPoints    int      `json:"minimumPoints"`
	Conservative     bool     `json:"conservative"`
	Margin           float64  `json:"margin"`
	DraftSessions    int      `json:"draftSessions"`
	AdditionalRuns   int      `json:"additionalRuns"`
	DraftedFrom      []string `json:"draftedFrom"`
	MeasuredOn       []string `json:"measuredOn"`
	// Under this share of its known runs a skill is rarely opened. Zero for a rule file.
	RarelyOpenedBelow float64 `json:"rarelyOpenedBelow,omitempty"`
}

// Off leaves every task with the original arms, without a drafting call. Enabled runs sample
// without replacement independently of repository order, task names and hidden outcomes.
func NewProgramEvalDraftPlan(tasks []ProgramEvalTask, rule ProgramEvalRule, model string, settings *ProgramSettings) (*ProgramEvalDraftPlan, error) {
	return newProgramEvalDraftPlan(tasks, rule, model, settings, templateEvalCell{}, nil)
}

// The trusted suite can supply an independently verified, matched pilot.
// The drafting model and its source tasks never stand in for the evaluator.
func newProgramEvalDraftPlan(tasks []ProgramEvalTask, rule ProgramEvalRule, model string, settings *ProgramSettings, cell templateEvalCell, pilot *templateEvalPilot) (*ProgramEvalDraftPlan, error) {
	if settings == nil {
		settings = DefaultProgramSettings()
	}
	if settings.EvalRunCount < 3 || settings.EvalMargin < 0 || settings.EvalMargin >= 1 || math.IsNaN(settings.EvalMargin) || settings.EvalDraftByteCount <= 0 || !programEvalDraftText(rule.Text, settings.EvalDraftByteCount) || !rule.valid() || len(tasks) == 0 {
		return nil, ErrProgramEvalEvidence
	}
	seen := map[string]bool{}
	for _, task := range tasks {
		if task.Name == "" || task.Module == "" || task.BaseCommit == "" || seen[task.Name] {
			return nil, ErrProgramEvalEvidence
		}
		seen[task.Name] = true
	}
	plan := &ProgramEvalDraftPlan{model: model, rule: rule, settings: *settings, held: slices.Clone(tasks)}
	if cell.Runs != settings.EvalRunCount {
		pilot = nil
	}
	if model == "" {
		plan.power = templateMinimumEffect(cell, plan.held, pilot)
		return plan, nil
	}
	if strings.TrimSpace(model) == "" {
		return nil, ErrProgramEvalEvidence
	}
	source, held, err := programEvalSplit(tasks)
	if err != nil {
		return nil, err
	}
	plan.source, plan.held = source, held
	plan.power = templateMinimumEffect(cell, plan.held, pilot)
	return plan, nil
}

// Whether the rule names a file, and a skill's file its skill.
func (self *ProgramEvalRule) valid() bool {
	if !templatePath(self.Path) {
		return false
	}
	if self.Skill == "" {
		return true
	}
	declared, err := importDeclaredSkill([]byte(self.Text))
	return err == nil && declared == self.Skill && path.Base(self.Path) == skillFileName
}

// A quarter of the tasks to write from, drawn at random, and the rest to measure on. Neither ever holds one of the other.
func programEvalSplit(tasks []ProgramEvalTask) (source []ProgramEvalTask, held []ProgramEvalTask, err error) {
	count := len(tasks) / 4
	if count == 0 {
		return nil, nil, ErrProgramEvalEvidence
	}
	held = slices.Clone(tasks)
	for i := range count {
		draw, err := rand.Int(rand.Reader, big.NewInt(int64(len(tasks)-i)))
		if err != nil {
			return nil, nil, err
		}
		j := i + int(draw.Int64())
		held[i], held[j] = held[j], held[i]
	}
	return held[:count:count], held[count:], nil
}

// The report names both populations so reviewers can reproduce the split.
func (self *ProgramEvalDraftPlan) Preview() ProgramEvalDraftPreview {
	preview := ProgramEvalDraftPreview{
		Minimum:          self.power.minimum,
		MinimumPoints:    self.power.points,
		Conservative:     self.power.conservative,
		PlannedDeviation: self.power.deviation,
		Margin:           self.settings.EvalMargin,
	}
	if self.rule.Skill != "" {
		preview.RarelyOpenedBelow = self.settings.EvalRarelyOpenedBelow
	}
	for _, task := range self.source {
		preview.DraftedFrom = append(preview.DraftedFrom, task.Name)
	}
	for _, task := range self.held {
		preview.MeasuredOn = append(preview.MeasuredOn, task.Name)
	}
	if self.model != "" {
		preview.DraftSessions = 2
		preview.AdditionalRuns = preview.DraftSessions * len(self.held) * self.settings.EvalRunCount
	}
	return preview
}

// An admitted draft is scoped to one plan. It is never a file write.
type ProgramEvalDraft struct {
	plan  *ProgramEvalDraftPlan
	scope string
	text  string
}

// The rule text to use on the measurement arm only.
func (self *ProgramEvalDraft) Text() string { return self.text }

// Bound proposed edits and source material before composing a model request.
func programEvalDraftText(text string, limit int) bool {
	return len(text) <= limit && strings.TrimSpace(text) != "" && utf8.ValidString(text) && !strings.ContainsRune(text, '\x00')
}

// What a draft is on, in a report's words.
const (
	programEvalScopeAgents      = "how the agents work"
	programEvalScopeRepository  = "what this repository needs"
	programEvalScopeDescription = "its description"
	programEvalScopeLibrary     = "the library"
)

// The practice runs, as the drafting model reads them.
type programEvalPractice struct {
	evidence string
	// Runs, those known to have opened the skill or not, and those that opened it.
	runCount    int
	knownCount  int
	openedCount int
	// Runs that failed, and of these the ones that opened the skill.
	failedCount       int
	failedOpenedCount int
}

// Reads the practice runs once, each after its admission and its crossing, the failed ones first. onlyFailed leaves the
// others unread. skill is "" where the runs had none to open.
func (self *ProgramEvalDraftSources) practice(ctx context.Context, tasks []ProgramEvalTask, runs int, model string, skill string, onlyFailed bool, limit int) (*programEvalPractice, error) {
	practice := &programEvalPractice{}
	seen := map[Id]bool{}
	guests := map[Id]bool{}
	var rows []*ProgramEvalTrajectory
	for _, task := range tasks {
		for i := range runs {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			row, err := self.AsWritten(ctx, task, i)
			if err != nil {
				return nil, err
			}
			if row == nil || row.Read == nil || row.Run == (Id{}) || seen[row.Run] || row.Snapshot.Admit(task) != nil || guests[row.Snapshot.Guest] ||
				!row.Opening.fits(skill) {
				return nil, ErrProgramEvalEvidence
			}
			seen[row.Run], guests[row.Snapshot.Guest] = true, true
			practice.runCount++
			if row.Opening == SkillOpened || row.Opening == SkillNotOpened {
				practice.knownCount++
			}
			if row.Opening == SkillOpened {
				practice.openedCount++
			}
			if !row.Passed {
				practice.failedCount++
				if row.Opening == SkillOpened {
					practice.failedOpenedCount++
				}
			}
			rows = append(rows, row)
		}
	}
	slices.SortStableFunc(rows, func(a *ProgramEvalTrajectory, b *ProgramEvalTrajectory) int {
		switch {
		case a.Passed == b.Passed:
			return 0
		case b.Passed:
			return -1
		}
		return 1
	})
	var body strings.Builder
	for i, row := range rows {
		if onlyFailed && row.Passed {
			break
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if row.Private {
			if self.Cross == nil {
				return nil, ErrHarnessApprovalRefused
			}
			if err := self.Cross(ctx, row.Run, model); err != nil {
				return nil, err
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		trajectory, output, err := row.Read(ctx)
		if err != nil {
			return nil, err
		}
		if !programEvalDraftText(trajectory, limit) || !programEvalDraftText(output, limit) {
			return nil, ErrProgramEvalEvidence
		}
		fmt.Fprintf(&body, "%s\n%s\n%s\n", row.line(i+1), HarnessUntrustedText("trajectory", trajectory), HarnessUntrustedText("worker output", output))
	}
	practice.evidence = body.String()
	return practice, nil
}

// What the drafting model is told of a run, and all it is told of its grading.
func (self *ProgramEvalTrajectory) line(number int) string {
	line := fmt.Sprintf("Run %d: ", number)
	if self.Passed {
		line += "passed"
	} else {
		line += "failed"
	}
	switch self.Opening {
	case SkillOpened:
		line += "; it opened the skill"
	case SkillNotOpened:
		line += "; it didn't open the skill"
	case SkillOpeningNotKnown:
		line += "; not known whether it opened the skill"
	}
	if self.LimitHit {
		line += "; it ended at its limit"
	}
	return line
}

// A proposal gets which practice runs passed, which opened the skill and which ended at a limit. It gets no tests, no
// word of a checker, no measurement and no other proposal. Read the same trajectories once, then give each independent
// drafting session the same fenced evidence.
func (self *ProgramEvalDraftPlan) Drafts(ctx context.Context, sources *ProgramEvalDraftSources) ([]*ProgramEvalDraft, error) {
	if self.model == "" {
		return nil, nil
	}
	if sources == nil || sources.AdmitSpend == nil || sources.AsWritten == nil || sources.Draft == nil || !self.used.CompareAndSwap(false, true) {
		return nil, ErrProgramEvalEvidence
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := sources.AdmitSpend(ctx, self.Preview()); err != nil {
		return nil, err
	}
	practice, err := sources.practice(ctx, self.source, self.settings.EvalRunCount, self.model, self.rule.Skill, false, self.settings.EvalDraftByteCount)
	if err != nil {
		return nil, err
	}
	var drafts []*ProgramEvalDraft
	for _, scope := range self.scopes(practice) {
		ask := &ProgramEvalDraftAsk{Model: self.model, Scope: scope, Rule: self.rule.Text, Evidence: practice.evidence, Instructions: self.rule.instructions(scope, practice)}
		text, dropped, err := sources.write(ctx, ask, self.source[0], &self.settings, func(answer string) string { return self.rule.fault(answer, scope) })
		if err != nil {
			return nil, err
		}
		if dropped {
			self.dropped++
		}
		if text != "" && (len(drafts) == 0 || drafts[0].text != text) {
			drafts = append(drafts, &ProgramEvalDraft{plan: self, scope: scope, text: text})
		}
	}
	return drafts, nil
}

// What the drafts are on (§54.5). A skill most runs didn't open first needs a better description, and its text is changed
// only for a failure in a run that opened it.
func (self *ProgramEvalDraftPlan) scopes(practice *programEvalPractice) []string {
	texts := []string{programEvalScopeAgents, programEvalScopeRepository}
	if self.rule.Skill == "" {
		return texts
	}
	if practice.failedOpenedCount == 0 {
		texts = nil
	}
	if 0 < practice.knownCount && float64(practice.openedCount) < self.settings.EvalRarelyOpenedBelow*float64(practice.knownCount) {
		return append([]string{programEvalScopeDescription}, texts[min(1, len(texts)):]...)
	}
	return texts
}

// Asks for a draft and holds it against its rules and its commands. A fault sends it back once, and a second one drops
// it. "" without a drop is a model that would keep the text as it is.
func (self *ProgramEvalDraftSources) write(ctx context.Context, ask *ProgramEvalDraftAsk, task ProgramEvalTask, settings *ProgramSettings, faultOf func(text string) string) (text string, dropped bool, err error) {
	for attempt := range 2 {
		if err := ctx.Err(); err != nil {
			return "", false, err
		}
		answer, err := self.Draft(ctx, ask)
		if err != nil {
			return "", false, err
		}
		if answer == nil || !programEvalDraftText(answer.Text, settings.EvalDraftByteCount) {
			return "", false, ErrProgramEvalEvidence
		}
		// a first skill has nothing to keep
		if ask.Rule != "" && (strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(answer.Text), "."), "keep the rule as it is") || strings.TrimSpace(answer.Text) == strings.TrimSpace(ask.Rule)) {
			return "", false, nil
		}
		fault := faultOf(answer.Text)
		if fault == "" {
			fault, err = self.runCommands(ctx, task, answer.Commands, settings)
			if err != nil {
				return "", false, err
			}
		}
		if fault == "" {
			return answer.Text, false, nil
		}
		if attempt == 0 {
			next := *ask
			next.Evidence += fmt.Sprintf("Your first draft can't be used. %s\n%s\nWrite it again, whole. There is no third try.\n", fault, HarnessUntrustedText("your first draft", answer.Text))
			ask = &next
		}
	}
	return "", true, nil
}

// Runs each command a draft relies on, once and in a snapshot of its own, up to the first that fails. The answer is what
// is wrong with them, "" for nothing.
func (self *ProgramEvalDraftSources) runCommands(ctx context.Context, task ProgramEvalTask, commands []string, settings *ProgramSettings) (string, error) {
	if settings.EvalDraftCommandCount < len(commands) {
		return fmt.Sprintf("It lists %d commands. The most is %d.", len(commands), settings.EvalDraftCommandCount), nil
	}
	if len(commands) != 0 && self.Check == nil {
		return "", ErrProgramEvalEvidence
	}
	guests := map[Id]bool{}
	for _, command := range commands {
		if strings.TrimSpace(command) == "" || !programPlainText(command, true) {
			return "One of its commands is empty or can't be typed.", nil
		}
		if err := ctx.Err(); err != nil {
			return "", err
		}
		result, err := self.Check(ctx, task, command)
		if err != nil {
			return "", err
		}
		if result == nil || result.Snapshot.Admit(task) != nil || guests[result.Snapshot.Guest] {
			return "", ErrProgramEvalEvidence
		}
		guests[result.Snapshot.Guest] = true
		if result.ExitCode == 0 && !result.TimedOut {
			continue
		}
		how := fmt.Sprintf("ended with code %d", result.ExitCode)
		if result.TimedOut {
			how = "didn't end in its time"
		}
		output := strings.ToValidUTF8(result.Output, "")
		if settings.EvalDraftByteCount < len(output) {
			// the end says what went wrong
			output = strings.ToValidUTF8(output[len(output)-settings.EvalDraftByteCount:], "")
		}
		return fmt.Sprintf("A command it relies on %s, in a fresh checkout with no network.\n%s", how, HarnessUntrustedText("the command and its output", command+"\n"+output)), nil
	}
	return "", nil
}

// How many drafts were given up before they were measured.
func (self *ProgramEvalDraftPlan) DroppedCount() int { return self.dropped }

// A grade comes from the independent hidden checker, after both drafting sessions finish.
type ProgramEvalGrade struct {
	Snapshot ProgramEvalSnapshot
	Passed   bool
	NanoUsd  uint64
	// Whether the run opened the skill, "" for a rule file.
	Opening SkillOpening
}

// One held-out task. The wordings are the template's one or two meaning-preserving arms.
type ProgramEvalDraftGrade struct {
	Task      string
	AsWritten []ProgramEvalGrade
	Wordings  [][]ProgramEvalGrade
	Draft     []ProgramEvalGrade
}

// A helping result can only propose a pull request. Review and merge stay with the owner.
type ProgramEvalDraftReport struct {
	Preview       ProgramEvalDraftPreview `json:"preview"`
	Scope         string                  `json:"scope"`
	Summary       string                  `json:"summary"`
	Gain          float64                 `json:"gain"`
	Low           float64                 `json:"low"`
	High          float64                 `json:"high"`
	WordingSpread float64                 `json:"wordingSpread"`
	Verdict       string                  `json:"verdict"`
	ProposedRule  string                  `json:"proposedRule,omitempty"`
	// Whether this draft's runs opened the skill too seldom to judge its text.
	RarelyOpened bool `json:"rarelyOpened,omitempty"`
}

// Use the original rule on the disjoint tasks, taking each task once and
// clustering the paired errors by pull-request module. Never extrapolate from one cluster.
func (self *ProgramEvalDraft) Compare(grades []ProgramEvalDraftGrade) (*ProgramEvalDraftReport, error) {
	if self == nil || self.plan == nil || self.text == "" || len(grades) != len(self.plan.held) || len(grades) == 0 {
		return nil, ErrProgramEvalEvidence
	}
	plan := self.plan
	seen := map[Id]bool{}
	byName := map[string]ProgramEvalDraftGrade{}
	variants := len(grades[0].Wordings)
	if variants < 1 || variants > 2 {
		return nil, ErrProgramEvalEvidence
	}
	for _, row := range grades {
		if _, exists := byName[row.Task]; exists || len(row.Wordings) != variants {
			return nil, ErrProgramEvalEvidence
		}
		byName[row.Task] = row
	}
	sums := make([]float64, variants+2)
	costs := make([]float64, len(sums))
	clusters := map[string][]float64{}
	for _, task := range plan.held {
		row, ok := byName[task.Name]
		if !ok {
			return nil, ErrProgramEvalEvidence
		}
		var base float64
		for index, arm := range append([][]ProgramEvalGrade{row.AsWritten, row.Draft}, row.Wordings...) {
			if len(arm) != plan.settings.EvalRunCount {
				return nil, ErrProgramEvalEvidence
			}
			successes := 0
			for _, item := range arm {
				if item.Snapshot.Admit(task) != nil || seen[item.Snapshot.Guest] {
					return nil, ErrProgramEvalEvidence
				}
				seen[item.Snapshot.Guest] = true
				if !item.Opening.fits(plan.rule.Skill) {
					return nil, ErrProgramEvalEvidence
				}
				if item.Passed {
					successes++
				}
				costs[index] += float64(item.NanoUsd)
			}
			mean := float64(successes) / float64(len(arm))
			sums[index] += mean
			if index == 0 {
				base = mean
			}
			if index == 1 {
				clusters[task.Module] = append(clusters[task.Module], mean-base)
			}
		}
	}
	n := float64(len(grades))
	gain := (sums[1] - sums[0]) / n
	variance := 0.0
	for _, values := range clusters {
		total := 0.0
		for _, value := range values {
			total += value - gain
		}
		variance += total * total
	}
	half := 0.0
	if len(clusters) >= 2 {
		half = 1.96 * math.Sqrt(variance*float64(len(clusters))/float64(len(clusters)-1)) / n
	}
	low, high := sums[0], sums[0]
	for _, value := range sums[2:] {
		low, high = min(low, value), max(high, value)
	}
	report := &ProgramEvalDraftReport{Preview: plan.Preview(), Scope: self.scope, Gain: gain, Low: gain - half, High: gain + half, WordingSpread: (high - low) / n, Summary: fmt.Sprintf("Drafted from %d tasks, measured on %d", len(plan.source), len(plan.held))}
	if len(clusters) < 2 {
		report.Low = -1
		report.High = 1
	}
	report.RarelyOpened = self.openings(grades, true).rare(plan.settings.EvalRarelyOpenedBelow)
	report.Verdict = templateVerdictNone
	if len(plan.held) > 8 && len(clusters) >= 2 && plan.power.minimum <= 1 {
		report.Verdict = templateEvalVerdict(report.Low, report.High, gain, plan.settings.EvalMargin, report.WordingSpread, report.RarelyOpened, report.Low <= 0 && costs[1]*sums[0] > costs[0]*sums[1])
	}
	if report.Verdict == templateVerdictHelps {
		report.ProposedRule = self.text
	}
	return report, nil
}

// How often the runs of the draft, or those of the text as written, opened the skill. Nil for a rule file. No gain is
// given for the runs that opened it, since none of these runs is without the skill.
func (self *ProgramEvalDraft) openings(grades []ProgramEvalDraftGrade, draft bool) *ProgramSkillOpenings {
	if self.plan.rule.Skill == "" {
		return nil
	}
	openings := &ProgramSkillOpenings{}
	for _, row := range grades {
		arm := row.AsWritten
		if draft {
			arm = row.Draft
		}
		opened, known, passed := 0, 0, 0
		for _, grade := range arm {
			if grade.Opening == SkillOpened || grade.Opening == SkillNotOpened {
				known++
			}
			if grade.Opening == SkillOpened {
				opened++
				if grade.Passed {
					passed++
				}
			}
		}
		openings.add(opened, known, passed)
	}
	if !openings.sum(self.plan.settings.EvalRunCount, make([]float64, len(grades))) {
		return nil
	}
	openings.Gain = 0
	return openings
}
