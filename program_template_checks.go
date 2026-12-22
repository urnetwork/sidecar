//go:build !ios_extension && !sidecar_http

// T52 uses the last authenticated report and the member's independently
// versioned check history. A missing report has no verdict, even after a
// successful installation. No capability or raw check output leaves the host.
package sidecar

import (
	"cmp"
	"maps"
	"slices"
	"time"
)

// Only the person reviewing this entry sees this finding. The same identity
// marks it from the report or its pull request.
type ProgramTemplateFinding struct {
	Id        Id     `json:"id"`
	Rule      string `json:"rule"`
	Place     string `json:"place"`
	Message   string `json:"message"`
	Fix       string `json:"fix,omitempty"`
	NotUseful bool   `json:"not_useful"`
	CanMark   bool   `json:"can_mark"`
}

// Counts are for the last run. Rates use the separate bounded window.
type ProgramTemplateCheckView struct {
	Language      string                     `json:"language"`
	Tool          string                     `json:"tool"`
	State         string                     `json:"state"`
	Fixed         int                        `json:"fixed"`
	Left          int                        `json:"left"`
	NanoUsdPerFix uint64                     `json:"nano_usd_per_fix,omitempty"`
	MillisPerFix  int64                      `json:"millis_per_fix,omitempty"`
	Health        ProgramTemplateCheckHealth `json:"health"`
	Findings      []ProgramTemplateFinding   `json:"findings,omitempty"`
	CanResume     bool                       `json:"can_resume"`
	// What a paused check waits for, in the person's words (Appendix K's K-119).
	Waits string `json:"waits,omitempty"`
}

// One measured test in the private fast loop.
type ProgramTemplateTestTime struct {
	Test   string `json:"test"`
	Millis int64  `json:"millis"`
}

// The same strict threshold used by the CI gate.
type ProgramTemplateFastLoop struct {
	P90Millis    int64                     `json:"p90_millis"`
	BudgetMillis int64                     `json:"budget_millis"`
	WithinBudget bool                      `json:"within_budget"`
	Slowest      []ProgramTemplateTestTime `json:"slowest"`
}

// The host supplies an authenticated reference and its fresh CI state.
// Neither the review nor its display can open a browser or authorize a push.
type ProgramTemplatePullStatus struct {
	Pull string `json:"pull"`
	Ci   string `json:"ci"`
}

// The entry id binds mark and resume to the version on screen.
type ProgramTemplateChecksView struct {
	ProgramId Id                         `json:"program_id"`
	EntryId   Id                         `json:"entry_id"`
	Rows      []ProgramTemplateCheckView `json:"rows"`
	Fast      *ProgramTemplateFastLoop   `json:"fast,omitempty"`
	Open      *ProgramTemplatePullStatus `json:"open,omitempty"`
	Changes   *ProgramTemplatePullStatus `json:"changes,omitempty"`
	// What the last finished run came to, from its schedule's record (§41.8).
	Last *ProgramTemplateRunResult `json:"last,omitempty"`
}

// Sealed per-run detail is separate from the bounded history. It can still
// show earlier findings once they are too old to mark.
type templateRunCheck struct {
	revision string
	findings []ProgramTemplateFinding
	fixed    map[Id]bool
	nanoUsd  uint64
	elapsed  time.Duration
	eligible bool
}

// The vault reader authenticates the host, repository, schedule and version.
// No API request can populate this structure.
type templateCheckSnapshot struct {
	program Id
	entry   Id
	health  *templateHealthRecord
	checks  map[string]templateRunCheck
	fast    *ProgramTemplateCiEvidence
	tests   map[string]time.Duration
	open    *ProgramTemplatePullStatus
	changes *ProgramTemplatePullStatus
	canEdit bool
}

// Refuse a mismatch instead of displaying the preceding installation's rates.
func (self *templateCheckSnapshot) view(version *ProgramVersion, limit int) (*ProgramTemplateChecksView, error) {
	if self == nil || version == nil || version.Program == nil || version.Program.Kind != ProgramKindTemplate ||
		self.program == (Id{}) || self.entry == (Id{}) || self.program != version.Program.Id || self.entry != version.EntryId {
		return nil, ErrProgramVersionConflict
	}
	template := version.Program.Template
	revisions, err := templateCheckRevisions(template)
	if err != nil {
		return nil, err
	}
	if _, err := self.health.encode(template, limit); err != nil {
		return nil, err
	}
	for name, detail := range self.checks {
		if detail.revision == "" || detail.revision != templateRuleRevision(template, revisions, name) {
			return nil, ErrProgramInvalid
		}
	}
	view := &ProgramTemplateChecksView{ProgramId: self.program, EntryId: self.entry}
	seen := map[Id]bool{}
	for _, check := range template.Checks {
		name := templateCheckName(check)
		row, err := self.row(check, name, check.Tool, revisions[name], seen)
		if err != nil {
			return nil, err
		}
		view.Rows = append(view.Rows, *row)
		// Each linter golangci-lint reported has a row of its own under it.
		linters := map[string]bool{}
		for rule := range self.checks {
			linters[rule] = true
		}
		if self.health != nil {
			for _, rule := range self.health.Rules {
				linters[rule.Rule] = true
			}
		}
		for _, rule := range slices.Sorted(maps.Keys(linters)) {
			linter := templateCheckLinter(check, rule)
			if linter == "" {
				continue
			}
			row, err := self.row(check, rule, linter, revisions[name], seen)
			if err != nil {
				return nil, err
			}
			view.Rows = append(view.Rows, *row)
		}
	}
	if self.fast != nil {
		if template.Id != "ci-gate" {
			return nil, ErrProgramInvalid
		}
		view.Fast, err = self.fast.timings(self.tests)
		if err != nil {
			return nil, err
		}
	}
	if self.open != nil {
		value := *self.open
		view.Open = &value
	}
	if self.changes != nil {
		value := *self.changes
		view.Changes = &value
	}
	return view, nil
}

// One check's line. Its rates come from the sealed window, its counts from the
// last run's detail.
func (self *templateCheckSnapshot) row(check ProgramTemplateCheck, name, tool, revision string, seen map[Id]bool) (*ProgramTemplateCheckView, error) {
	detail, measured := self.checks[name]
	rule := templateRuleHealth{Rule: name, Revision: revision}
	if self.health != nil {
		if index, found := self.health.rule(name); found {
			rule = self.health.Rules[index]
		}
	}
	row := &ProgramTemplateCheckView{Language: check.Language, Tool: tool, Health: rule.report(measured && detail.eligible), State: "unavailable"}
	if measured {
		if err := detail.populate(row, rule.Findings, self.canEdit, seen); err != nil {
			return nil, err
		}
	}
	if rule.Paused {
		row.State = "paused"
		row.Waits = heldWaitOn(&HarnessWait{Row: "K-119", Cause: HarnessWaitPerson, Holds: HarnessWaitHoldsCall, On: "your Resume"}, time.Time{})
		row.CanResume = self.canEdit
	}
	return row, nil
}

// Show a mark only from verified health. Never trust a finding's own flags.
func (self templateRunCheck) populate(row *ProgramTemplateCheckView, history []templateHealthFinding, canEdit bool, seen map[Id]bool) error {
	if self.elapsed < 0 {
		return ErrProgramInvalid
	}
	row.State = "passing"
	for _, finding := range self.findings {
		if finding.Id == (Id{}) || seen[finding.Id] || finding.Rule == "" || finding.Place == "" || finding.Message == "" {
			return ErrProgramInvalid
		}
		seen[finding.Id] = true
		finding.CanMark = false
		finding.NotUseful = false
		if self.fixed[finding.Id] {
			row.Fixed++
		} else {
			row.Left++
		}
		for _, stored := range history {
			if stored.Id == finding.Id {
				if stored.Fixed != self.fixed[finding.Id] {
					return ErrProgramInvalid
				}
				finding.NotUseful = stored.NotUseful
				finding.CanMark = canEdit && !stored.NotUseful
				break
			}
		}
		row.Findings = append(row.Findings, finding)
	}
	if row.Fixed+row.Left > 0 {
		row.State = "findings"
	}
	if row.Fixed > 0 {
		row.NanoUsdPerFix = self.nanoUsd / uint64(row.Fixed)
		row.MillisPerFix = self.elapsed.Milliseconds() / int64(row.Fixed)
	}
	return nil
}

// Use the nearest rank of all fast-loop samples and retain the exact comparison
// even if rounding to milliseconds makes a boundary look equal.
func (self *ProgramTemplateCiEvidence) timings(tests map[string]time.Duration) (*ProgramTemplateFastLoop, error) {
	measured, ok := self.percentile()
	if !ok || len(tests) == 0 {
		return nil, ErrProgramInvalid
	}
	view := &ProgramTemplateFastLoop{P90Millis: measured.Milliseconds(), BudgetMillis: self.FastLimit.Milliseconds(), WithinBudget: measured < self.FastLimit}
	for name, duration := range tests {
		if name == "" || duration <= 0 {
			return nil, ErrProgramInvalid
		}
		view.Slowest = append(view.Slowest, ProgramTemplateTestTime{Test: name, Millis: duration.Milliseconds()})
	}
	slices.SortFunc(view.Slowest, func(a, b ProgramTemplateTestTime) int {
		if order := cmp.Compare(tests[b.Test], tests[a.Test]); order != 0 {
			return order
		}
		return cmp.Compare(a.Test, b.Test)
	})
	return view, nil
}
