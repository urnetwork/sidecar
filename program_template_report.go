//go:build !ios_extension && !sidecar_http

// T53 reads only frozen, paired measurements. The visible draft and the
// proposal use the same compared text. An account's private tasks and costs
// never become part of the release's public benchmark.
package sidecar

import (
	"crypto/sha256"
	"math"
	"slices"
)

// The before and after figures use the same held-out tasks, even for a draft
// that does not warrant a pull request.
type ProgramTemplateDraftFigures struct {
	Pass           float64 `json:"pass"`
	PassAll        float64 `json:"pass_all"`
	NanoUsdPerPass float64 `json:"nano_usd_per_pass"`
}

// A comparison does not make a pull request. Only an already-reviewed,
// authenticated proposal can add its reference to a helping draft.
type ProgramTemplateDraftView struct {
	Model  string                      `json:"model"`
	Change ProgramTemplateChange       `json:"change"`
	Before ProgramTemplateDraftFigures `json:"before"`
	After  ProgramTemplateDraftFigures `json:"after"`
	Report *ProgramEvalDraftReport     `json:"report"`
	Pull   *ProgramTemplatePullStatus  `json:"pull,omitempty"`
}

// The margin and detectable effect come from the original preview.
// Removal is a separate reviewed proposal and never an instruction to edit.
type ProgramTemplateReportView struct {
	ProgramId Id                          `json:"program_id"`
	EntryId   Id                          `json:"entry_id"`
	Report    ProgramTemplateEvalReport   `json:"report"`
	Removal   *ProgramTemplatePullStatus  `json:"removal,omitempty"`
	Drafts    []*ProgramTemplateDraftView `json:"drafts,omitempty"`
	// The report's words, and every rule with a report, by which another one is asked for.
	Words string                   `json:"words"`
	Rules []ProgramTemplateEvalRef `json:"rules,omitempty"`
}

// Inputs from one sealed evaluation. No trajectories, hidden checkers or
// claims supplied by the app are needed to build the view.
type templateEvalSnapshot struct {
	program Id
	entry   Id
	plan    *templateEvalPlan
	report  *ProgramTemplateEvalReport
	removal *ProgramTemplatePullStatus
	drafts  []templateDraftResult
	reports []ProgramTemplateEvalRef
}

// Grades belong to this exact draft and its held-out partition.
type templateDraftResult struct {
	draft  *ProgramEvalDraft
	grades []ProgramEvalDraftGrade
	pull   *ProgramTemplatePullStatus
}

// Check the displayed wording, task order and plan before recomputing the
// paired result. Refuse an outdated threshold or a stale positive verdict.
func (self *templateEvalSnapshot) view(version *ProgramVersion) (*ProgramTemplateReportView, error) {
	if self == nil || version == nil || version.Program == nil || version.Program.Kind != ProgramKindTemplate ||
		version.Program.Template == nil || version.Program.Template.Id != "evals" || self.program == (Id{}) || self.entry == (Id{}) ||
		self.program != version.Program.Id || self.entry != version.EntryId {
		return nil, ErrProgramVersionConflict
	}
	plan, report := self.plan, self.report
	if plan == nil || report == nil || plan.preview != report.Preview || len(plan.tasks) == 0 || len(plan.tasks) != len(report.Tasks) ||
		len(plan.tasks) != plan.preview.Tasks || len(plan.arms) < 3 || len(plan.arms) > 4 || len(plan.arms) != plan.preview.Arms ||
		len(plan.arms) != len(report.Arms) || plan.arms[0] != "" || plan.preview.RuleSha256 != sha256.Sum256([]byte(plan.arms[1])) ||
		len(self.drafts) > 2 || self.removal != nil && report.Verdict != "hurts" && report.Verdict != "costs more for nothing" {
		return nil, ErrProgramEvalEvidence
	}
	for i, task := range plan.tasks {
		if task.Name != report.Tasks[i] {
			return nil, ErrProgramEvalEvidence
		}
	}
	result := *report
	result.Tasks = slices.Clone(report.Tasks)
	result.Arms = slices.Clone(report.Arms)
	for i, arm := range report.Arms {
		if arm.Text != plan.arms[i] || len(arm.TaskMeans) != len(plan.tasks) {
			return nil, ErrProgramEvalEvidence
		}
		total, all := 0.0, 0
		for _, mean := range arm.TaskMeans {
			if mean < 0 || mean > 1 || math.IsNaN(mean) {
				return nil, ErrProgramEvalEvidence
			}
			total += mean
			if mean == 1 {
				all++
			}
		}
		if math.IsNaN(arm.Metrics.Success) || math.Abs(total/float64(len(plan.tasks))-arm.Metrics.Success) > 1e-10 ||
			float64(all)/float64(len(plan.tasks)) != arm.PassAll {
			return nil, ErrProgramEvalEvidence
		}
		result.Arms[i].TaskMeans = slices.Clone(arm.TaskMeans)
	}
	result.cluster(plan.tasks)
	if result.Low != report.Low || result.High != report.High || result.Gain != report.Gain || result.Verdict != report.Verdict || result.WordingSpread != report.WordingSpread {
		return nil, ErrProgramEvalEvidence
	}
	view := &ProgramTemplateReportView{ProgramId: self.program, EntryId: self.entry, Report: result, Words: result.Words(), Rules: slices.Clone(self.reports)}
	if self.removal != nil {
		removal := *self.removal
		view.Removal = &removal
	}
	for i, candidate := range self.drafts {
		draft, err := candidate.review(plan)
		if err != nil {
			return nil, err
		}
		if i > 0 && (candidate.draft.plan != self.drafts[0].draft.plan || draft.Report.Scope == view.Drafts[0].Report.Scope || draft.Change.After == view.Drafts[0].Change.After) {
			return nil, ErrProgramEvalEvidence
		}
		view.Drafts = append(view.Drafts, draft)
	}
	return view, nil
}

// Check the complete partition against the measured inputs, including base
// commits and modules. Compare performs independent grade and isolation checks.
func (self *templateDraftResult) review(original *templateEvalPlan) (*ProgramTemplateDraftView, error) {
	draft := self.draft
	if draft == nil || draft.plan == nil || draft.plan.rule != original.arms[1] || draft.plan.model == "" ||
		draft.plan.settings.EvalRunCount != original.preview.Runs || draft.plan.settings.EvalMargin != original.preview.Margin ||
		len(draft.plan.source) == 0 || !draft.plan.used.Load() {
		return nil, ErrProgramEvalEvidence
	}
	remaining := map[string]ProgramEvalTask{}
	for _, task := range original.tasks {
		remaining[task.Name] = task
	}
	for _, task := range slices.Concat(draft.plan.source, draft.plan.held) {
		if expected, ok := remaining[task.Name]; !ok || expected != task {
			return nil, ErrProgramEvalEvidence
		}
		delete(remaining, task.Name)
	}
	if len(remaining) != 0 {
		return nil, ErrProgramEvalEvidence
	}
	report, err := draft.Compare(self.grades)
	if err != nil || self.pull != nil && report.ProposedRule == "" {
		return nil, ErrProgramEvalEvidence
	}
	view := &ProgramTemplateDraftView{
		Model:  draft.plan.model,
		Change: ProgramTemplateChange{Path: original.preview.Path, Action: "update", Before: draft.plan.rule, After: draft.Text()},
		Before: self.figures(false), After: self.figures(true), Report: report,
	}
	if self.pull != nil {
		pull := *self.pull
		view.Pull = &pull
	}
	return view, nil
}

// Compute only on the validated grade rows. All failed attempts contribute
// their cost. A zero pass fraction has no per-pass price.
func (self *templateDraftResult) figures(draft bool) ProgramTemplateDraftFigures {
	var cost, passes, count, all float64
	for _, row := range self.grades {
		grades := row.AsWritten
		if draft {
			grades = row.Draft
		}
		perfect := true
		for _, grade := range grades {
			count++
			cost += float64(grade.NanoUsd)
			if grade.Passed {
				passes++
			} else {
				perfect = false
			}
		}
		if perfect {
			all++
		}
	}
	figures := ProgramTemplateDraftFigures{Pass: passes / count, PassAll: all / float64(len(self.grades))}
	if passes > 0 {
		figures.NanoUsdPerPass = cost / passes
	}
	return figures
}
