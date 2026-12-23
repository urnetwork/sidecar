//go:build !ios_extension && !sidecar_http

// The runner's private check workspace is opened for one live schedule
// occurrence. No installer, shell, push or review decision crosses this boundary.
package sidecar

import (
	"context"
	"maps"
	"slices"
)

// Identifies this claim on this runner. The host must independently verify
// the active receipt, signed model and repository before opening a checkout.
type ProgramTemplateRunScope struct {
	RunnerId   Id
	ProgramId  Id
	EntryId    Id
	ScheduleId Id
	ApprovalId Id
	RunId      Id
	Repository string
	Base       string
	Model      string
}

// The full immutable starting tree. Additional controls and suppression
// markers can only restrict a fix. No checkout can add a personal exception.
type ProgramTemplateRunBase struct {
	Scope        ProgramTemplateRunScope
	Cell         ProgramTemplateCell
	Files        map[string]string
	Controls     []string
	Suppressions []string
}

// A private result retained for later review. A nil candidate means no edit.
// Only the record writer can commit the rule window.
type ProgramTemplateRunReview struct {
	// The direct observed replacement in the same sealed vault. Zero
	// means this run recorded no findings. Verify the link independently
	// before attaching private details to any current program version.
	ObservedEntryId Id
	Revisions       map[string]string
	Candidate       map[string]string
	Paused          []string
	Findings        []ProgramTemplateRunFinding
	Attempts        int
	Fixed           int
	Left            int
	// What the run came to, as its schedule's record will hold it (§41.8): the
	// words, counts and notes a pull request's body and an open thread are made of.
	Result ProgramTemplateRunResult
	// Files the Harness itself adds to the work, by path, for its branch: the mutation score (§41.16). They are no part
	// of Candidate, which is the agent's alone.
	Written map[string]string
	// The agent's last words, whole. A pull request's body holds at most 500 characters of them, under their own
	// heading (§41.12), and no record holds them.
	Reply string
}

// The runner reports an observed fix. Marks and resumption belong to a person.
type ProgramTemplateRunFinding struct {
	Rule      string
	FindingId Id
	Fixed     bool
}

// The host verifies the exact signed claim, held permissions and working tree
// on each call. Retention is private, idempotent by run id and cannot publish.
type ProgramTemplateRunWorkspace interface {
	ProgramTemplateRunChecks
	Base(ctx context.Context) (*ProgramTemplateRunBase, error)
	Meter(ctx context.Context, scope ProgramTemplateRunScope) (remainingNanoUsd uint64, turns int, err error)
	Retain(ctx context.Context, scope ProgramTemplateRunScope, review *ProgramTemplateRunReview) error
	Close() error
}

// Require the complete path set seen by the detector and every reviewed
// configuration byte. A language marker may omit the source text at preview.
func (self *ProgramTemplateRunBase) guard(scope ProgramTemplateRunScope, files map[string]string) (templateGuard, error) {
	if self == nil || self.Scope != scope || len(files) == 0 || len(self.Files) != len(files) {
		return templateGuard{}, ErrProgramStandingNotCovered
	}
	guard := templateGuard{base: maps.Clone(self.Files), controls: map[string]bool{}, suppressions: slices.Clone(self.Suppressions)}
	for _, name := range self.Controls {
		if !templatePath(name) {
			return templateGuard{}, ErrProgramInvalid
		}
		guard.controls[name] = true
	}
	for name, preview := range files {
		if text, exists := self.Files[name]; !exists || (preview != "" || guard.controlled(name)) && text != preview {
			return templateGuard{}, ErrProgramStandingNotCovered
		}
	}
	return guard, nil
}

// Copy the checked result. A host receiving the review never gains the signed
// observation, prior marks, vault keys or the authority to close a finding.
func (self *templateRunResult) privateReview() *ProgramTemplateRunReview {
	review := &ProgramTemplateRunReview{Candidate: maps.Clone(self.tree), Paused: slices.Clone(self.paused), Attempts: self.attempts, Fixed: self.fixed, Left: self.left, Reply: self.reply}
	for _, item := range self.observations {
		review.Findings = append(review.Findings, ProgramTemplateRunFinding{Rule: item.Rule, FindingId: item.FindingId, Fixed: item.Fixed})
	}
	return review
}
