//go:build !ios_extension && !sidecar_http

// The enrolled checkout and publication are separate. Run the real verifier
// and fixer with a synthetic checkout, then require exactly one private review.
package sidecar

import (
	"context"
	"maps"
	"testing"
	"time"
)

// Only the host of this scope can open the scratch tree.
type templatePrivateWorkspace struct {
	*templateTestRunWork
	base   ProgramTemplateRunBase
	scope  ProgramTemplateRunScope
	review *ProgramTemplateRunReview
	closed bool
}

// Return a deliberately stale checkout for the missing-scope controls.
func (self *templatePrivateWorkspace) Base(ctx context.Context) (*ProgramTemplateRunBase, error) {
	return &self.base, ctx.Err()
}

// A changed claim or a revoked permission immediately stops the workspace.
func (self *templatePrivateWorkspace) Meter(ctx context.Context, scope ProgramTemplateRunScope) (uint64, int, error) {
	if self.scope != scope || self.revoked || self.closed {
		return 0, 0, ErrProgramStandingNotCovered
	}
	return 90, 4, ctx.Err()
}

// Never hand a stale candidate to a separate review.
func (self *templatePrivateWorkspace) Retain(ctx context.Context, scope ProgramTemplateRunScope, review *ProgramTemplateRunReview) error {
	if _, _, err := self.Meter(ctx, scope); err != nil {
		return err
	}
	if self.review != nil {
		return ErrProgramStandingNotCovered
	}
	self.review = review
	return nil
}

// Even a rejected checkout must close.
func (self *templatePrivateWorkspace) Close() error {
	self.closed = true
	return nil
}

// Scope drift, unavailable authority, a changed policy file and a failed
// observation all stop retention. The signed history controls cover activation.
func TestProgramTemplateRunWorkspace(t *testing.T) {
	for _, mode := range []string{"clean", "no findings", "unavailable", "denied", "deadline", "schedule", "runner", "version", "approval", "occurrence", "base", "model", "control", "missing", "extra", "unsafe", "tampered", "revoke", "observation", "cancelled", "missing receipt", "stale receipt"} {
		t.Run(mode, func(t *testing.T) {
			run, tools := testTemplateRepair(mode)
			for i := range run.checks {
				run.checks[i].Language = "Go"
			}
			run.template.Checks = run.checks
			selected := run.template.Selection
			selected.ScheduleId = NewId()
			program := &Program{Id: NewId(), Template: run.template, Agents: []ProgramAgent{{}}}
			program.Agents[0].Spec.Instructions = "unmeasured"
			start := &ProgramScheduledStart{RunId: NewId(), ApprovalId: NewId(), Version: &ProgramVersion{Program: program, EntryId: NewId()}, Approval: run.approval}
			scope := ProgramTemplateRunScope{RunnerId: NewId(), ProgramId: program.Id, EntryId: start.Version.EntryId, RunId: start.RunId, ApprovalId: start.ApprovalId,
				ScheduleId: selected.ScheduleId, Repository: selected.Repository, Base: "current", Model: selected.Model}
			run.approval.Schedule = ProgramStandingSchedule{ScheduleId: scope.ScheduleId, RunnerSidecarId: scope.RunnerId}
			repo := &ProgramTemplateRepository{Files: maps.Clone(run.guard.base), RunnerId: scope.RunnerId, Model: scope.Model, Base: scope.Base}
			repo.Files["api/user.go"] = ""
			preview := &ProgramTemplatePreview{ToolPins: run.pins, Checks: run.checks}
			work := &templatePrivateWorkspace{templateTestRunWork: tools, scope: scope, base: ProgramTemplateRunBase{Scope: scope, Files: maps.Clone(run.guard.base)}}
			opened := false
			repo.OpenChecks = func(ctx context.Context, got ProgramTemplateRunScope) (ProgramTemplateRunWorkspace, error) {
				if got != scope || opened {
					t.Fatal("unexpected checkout")
				}
				opened = true
				return work, ctx.Err()
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			switch mode {
			case "no findings":
				work.base.Files["api/user.go"] = "fixed"
			case "unavailable":
				repo.OpenChecks = nil
			case "deadline":
				ctx = context.WithoutCancel(t.Context())
			case "schedule":
				selected.ScheduleId = NewId()
			case "runner":
				work.base.Scope.RunnerId = NewId()
			case "version":
				work.base.Scope.EntryId = NewId()
			case "approval":
				work.base.Scope.ApprovalId = NewId()
			case "occurrence":
				work.base.Scope.RunId = NewId()
			case "base":
				work.base.Scope.Base = "other"
			case "model":
				work.base.Scope.Model = "other"
			case "control":
				work.base.Files[".golangci.yml"] = "changed"
			case "missing":
				delete(work.base.Files, "api/user.go")
			case "extra":
				work.base.Files["other.go"] = ""
			case "unsafe":
				work.base.Controls = []string{"../other"}
			}
			current := func(ctx context.Context) error {
				if mode == "denied" {
					return ErrProgramStandingNotCovered
				}
				return ctx.Err()
			}
			observations := 0
			var finding Id
			receipt := NewId()
			observe := func(ctx context.Context, changes []templateObservation) (Id, error) {
				observations++
				if len(changes) != 1 || !changes[0].Fixed || changes[0].FindingId == (Id{}) {
					t.Fatal("wrong observation")
				}
				finding = changes[0].FindingId
				switch mode {
				case "observation":
					return Id{}, ErrProgramStandingHistoryUnproved
				case "cancelled":
					cancel()
				case "missing receipt":
					return Id{}, nil
				case "stale receipt":
					return scope.EntryId, nil
				}
				return receipt, nil
			}
			err := run.settings.runTemplateWorkspace(ctx, start, repo, preview, current, observe)
			if opened != work.closed {
				t.Fatal("checkout left open")
			}
			if mode == "no findings" {
				if err != nil || work.review == nil || work.review.ObservedEntryId != (Id{}) || work.review.Candidate != nil ||
					len(work.review.Findings) != 0 || observations != 0 || len(work.requests) != 0 || work.checks == 0 {
					t.Fatalf("unexpected record without findings %+v, error %v", work.review, err)
				}
				return
			}
			if mode == "clean" {
				if err != nil || work.review == nil || work.review.ObservedEntryId != receipt || work.review.Fixed != 1 || work.review.Revisions["Go/lint"] == "" || work.review.Candidate["api/user.go"] != "fixed" ||
					len(work.review.Findings) != 1 || work.review.Findings[0].FindingId != finding || observations != 1 || len(work.requests) != 1 ||
					work.requests[0].Instructions != run.template.Goal {
					t.Fatalf("private review %+v, error %v", work.review, err)
				}
				return
			}
			if err == nil || work.review != nil {
				t.Fatal("retained an unverified review", mode, err)
			}
			if (mode == "unavailable" || mode == "denied" || mode == "deadline" || mode == "schedule") && opened {
				t.Fatal("checkout before authorization")
			}
			wrote := mode == "observation" || mode == "cancelled" || mode == "missing receipt" || mode == "stale receipt"
			if wrote && observations != 1 || !wrote && observations != 0 {
				t.Fatal("unexpected observation count", observations)
			}
			if mode != "revoke" && !wrote && work.checks != 0 {
				t.Fatal("invoked a checker without proof")
			}
		})
	}
}
