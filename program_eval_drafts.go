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
// only after a private crossing, where required. No test or grading data is available here.
type ProgramEvalTrajectory struct {
	Run      Id
	Snapshot ProgramEvalSnapshot
	Private  bool
	Read     func(context.Context) (trajectory string, output string, err error)
}

// Owner-approved providers. A marked run needs an explicit crossing to the selected drafting
// model. The template binds the labels, disclosures, taint and protocol charges on its calls.
type ProgramEvalDraftSources struct {
	// Check the additional cost using the program's current budget and, if necessary, kind 21.
	AdmitSpend func(context.Context, ProgramEvalDraftPreview) error
	AsWritten  func(context.Context, ProgramEvalTask, int) (*ProgramEvalTrajectory, error)
	Cross      func(context.Context, Id, string) error
	Draft      func(ctx context.Context, model, scope, rule, evidence string) (string, error)
}

// The immutable task partition and predeclared margin used for all drafts of one rule.
type ProgramEvalDraftPlan struct {
	// Reserve the plan before invoking any callback, including when approval is declined.
	used     atomic.Bool
	model    string
	rule     string
	settings ProgramSettings
	source   []ProgramEvalTask
	held     []ProgramEvalTask
	power    templateEvalPower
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
}

// Off leaves every task with the original arms, without a drafting call. Enabled runs sample
// without replacement independently of repository order, task names and hidden outcomes.
func NewProgramEvalDraftPlan(tasks []ProgramEvalTask, rule, model string, settings *ProgramSettings) (*ProgramEvalDraftPlan, error) {
	return newProgramEvalDraftPlan(tasks, rule, model, settings, templateEvalCell{}, nil)
}

// The trusted suite can supply an independently verified, matched pilot.
// The drafting model and its source tasks never stand in for the evaluator.
func newProgramEvalDraftPlan(tasks []ProgramEvalTask, rule, model string, settings *ProgramSettings, cell templateEvalCell, pilot *templateEvalPilot) (*ProgramEvalDraftPlan, error) {
	if settings == nil {
		settings = DefaultProgramSettings()
	}
	if settings.EvalRunCount < 3 || settings.EvalMargin < 0 || settings.EvalMargin >= 1 || math.IsNaN(settings.EvalMargin) || settings.EvalDraftByteCount <= 0 || !programEvalDraftText(rule, settings.EvalDraftByteCount) || len(tasks) == 0 {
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
	count := len(tasks) / 4
	if count == 0 || strings.TrimSpace(model) == "" {
		return nil, ErrProgramEvalEvidence
	}
	for i := range count {
		draw, err := rand.Int(rand.Reader, big.NewInt(int64(len(tasks)-i)))
		if err != nil {
			return nil, err
		}
		j := i + int(draw.Int64())
		plan.held[i], plan.held[j] = plan.held[j], plan.held[i]
	}
	plan.source = plan.held[:count:count]
	plan.held = plan.held[count:]
	plan.power = templateMinimumEffect(cell, plan.held, pilot)
	return plan, nil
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

// A proposal gets no tests, outcomes, measurements or other proposal. Read the same
// trajectories once, then give each independent drafting session the same fenced evidence.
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
	var body strings.Builder
	runs := map[Id]bool{}
	guests := map[Id]bool{}
	limit := self.settings.EvalDraftByteCount
	for _, task := range self.source {
		for i := range self.settings.EvalRunCount {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			row, err := sources.AsWritten(ctx, task, i)
			if err != nil {
				return nil, err
			}
			if row == nil || row.Read == nil || row.Run == (Id{}) || runs[row.Run] || row.Snapshot.Admit(task) != nil || guests[row.Snapshot.Guest] {
				return nil, ErrProgramEvalEvidence
			}
			runs[row.Run], guests[row.Snapshot.Guest] = true, true
			if row.Private {
				if sources.Cross == nil {
					return nil, ErrHarnessApprovalRefused
				}
				if err := sources.Cross(ctx, row.Run, self.model); err != nil {
					return nil, err
				}
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			trajectory, output, err := row.Read(ctx)
			if err != nil {
				return nil, err
			}
			if !programEvalDraftText(trajectory, limit) || !programEvalDraftText(output, limit) {
				return nil, ErrProgramEvalEvidence
			}
			fmt.Fprintf(&body, "%s\n%s\n", HarnessUntrustedText("as-written trajectory", trajectory), HarnessUntrustedText("worker output", output))
		}
	}
	var drafts []*ProgramEvalDraft
	for _, scope := range []string{"how the agents work", "what this repository needs"} {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		text, err := sources.Draft(ctx, self.model, scope, self.rule, body.String())
		if err != nil {
			return nil, err
		}
		if strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(text), "."), "keep the rule as it is") || strings.TrimSpace(text) == strings.TrimSpace(self.rule) {
			continue
		}
		if !programEvalDraftText(text, limit) {
			return nil, ErrProgramEvalEvidence
		}
		if len(drafts) == 0 || drafts[0].text != text {
			drafts = append(drafts, &ProgramEvalDraft{plan: self, scope: scope, text: text})
		}
	}
	return drafts, nil
}

// A grade comes from the independent hidden checker, after both drafting sessions finish.
type ProgramEvalGrade struct {
	Snapshot ProgramEvalSnapshot
	Passed   bool
	NanoUsd  uint64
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
	switch {
	case len(plan.held) <= 8 || len(clusters) < 2 || plan.power.minimum > 1:
		report.Verdict = "no detectable difference"
	case report.Low > plan.settings.EvalMargin && gain > report.WordingSpread:
		report.Verdict = "helps"
		report.ProposedRule = self.text
	case report.High < 0:
		report.Verdict = "hurts"
	case report.Low <= 0 && costs[1]*sums[0] > costs[0]*sums[1]:
		report.Verdict = "costs more for nothing"
	default:
		report.Verdict = "no detectable difference"
	}
	return report, nil
}
