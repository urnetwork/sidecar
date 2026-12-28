//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A scheduled run's checks in the person's agents' enclave (DESIGN-COMPUTE §41.8). The enclave's own scheduler opens it:
// no device asks for one over a connection. It checks the base commit, each check in a fresh checkout, and proposes no
// change: a fix needs the evidence of §41.14 to §41.19 beside a green check, which nothing here gathers yet, so none is
// started and no model is paid.
package sidecar

import (
	"context"
	"io"
	"maps"
	"slices"
	"sync"
)

// One scheduled run of a template in the room, which finds and never fixes.
type templateRoomRun struct {
	room   *templateRoom
	target ProgramTemplateCheckout
	origin *programScheduledRun

	lock   sync.Mutex
	tree   *templateRoomTree
	left   uint64
	closed bool
}

var _ ProgramTemplateChecker = (*templateRoomRun)(nil)
var _ templateFixer = (*templateRoomRun)(nil)

// Opens a due run's checks, in the enclave whose scheduler claimed it.
func (self *templateRoomProvider) OpenTemplateRun(ctx context.Context, target ProgramTemplateCheckout) (ProgramTemplateChecker, error) {
	origin, _ := ctx.Value(approvalScheduleContextKey{}).(*programScheduledRun)
	if origin == nil || target.InstallEntryId != (Id{}) || target.Scope.RunId == (Id{}) || target.Scope.RunId != origin.root ||
		target.Scope.ProgramId != origin.program || target.Scope.ScheduleId != origin.schedule || target.Scope.ApprovalId != origin.approval ||
		target.Scope.RunnerId != target.Owner.DeviceId {
		return nil, ErrProgramStandingNotCovered
	}
	room, err := self.device.templateRoom()
	if err != nil {
		return nil, err
	}
	if _, _, err := room.check(ctx, target); err != nil {
		return nil, err
	}
	run := &templateRoomRun{room: room, target: target, origin: origin, left: origin.runNanoUsd}
	if err := room.hold(run); err != nil {
		return nil, err
	}
	return run, nil
}

// Whether the run may still go on for this checkout.
func (self *templateRoomRun) Current(ctx context.Context, target ProgramTemplateCheckout) error {
	self.lock.Lock()
	closed := self.closed
	self.lock.Unlock()
	if closed || target != self.target {
		return ErrProgramStandingNotCovered
	}
	_, _, err := self.room.check(ctx, target)
	return err
}

// The tool's bytes at one version of the release, with their hash.
func (self *templateRoomRun) Tool(ctx context.Context, tool string, version string) (io.ReadCloser, ProgramSha256, error) {
	return self.room.tool(tool, version)
}

// The base commit's files. No bench measured this enclave's way of working, so the cell names no such measurement.
func (self *templateRoomRun) Base(ctx context.Context) (*ProgramTemplateRunBase, error) {
	ctx, cancel := self.room.within(ctx)
	defer cancel()
	tree, err := self.room.base(ctx, self.target.Scope.Repository, self.target.Scope.Base)
	if err != nil {
		return nil, err
	}
	base := &ProgramTemplateRunBase{
		Scope: self.target.Scope,
		Cell: ProgramTemplateCell{Template: self.target.Template, Manifest: self.target.ReleaseSha256, Model: self.target.Scope.Model,
			HarnessVersion: Version},
		Files: maps.Clone(tree.files), Controls: slices.Sorted(maps.Keys(templateReleasePaths())),
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.closed || self.tree != nil {
		return nil, ErrProgramStandingNotCovered
	}
	self.tree = tree
	return base, nil
}

// What this device's ledger has left of the run's approved budget, which never grows back within the run.
func (self *templateRoomRun) Meter(ctx context.Context) (uint64, int, error) {
	harness, err := self.room.device.Harness()
	if err != nil {
		return 0, 0, err
	}
	if harness.runBudgets == nil {
		return 0, 0, ErrProgramTemplateUnavailable
	}
	ledger, err := harness.runBudgets.Ledger()
	if err != nil || ledger == nil {
		return 0, 0, ErrProgramTemplateUnavailable
	}
	left := ledger.Room(&ComputeBudget{Name: ComputeBudgetNameRun, SubjectId: self.origin.root, Period: ComputeBudgetPeriodRun,
		CapNanoUsd: self.origin.runNanoUsd, DeviceCounts: true})
	self.lock.Lock()
	defer self.lock.Unlock()
	self.left = min(self.left, left)
	return self.left, max(1, harness.settings.MaxTurnCount), ctx.Err()
}

// Runs one check over the files of tree.
func (self *templateRoomRun) CheckTree(ctx context.Context, tree map[string]string, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) ([]byte, int, error) {
	ctx, cancel := self.room.within(ctx)
	defer cancel()
	if err := self.Current(ctx, self.target); err != nil {
		return nil, 0, err
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.closed || self.tree == nil {
		return nil, 0, ErrProgramStandingNotCovered
	}
	if !templateGuestPaths(self.tree.links, tree) {
		return nil, 0, ErrProgramInvalid
	}
	done, err := self.room.enter(ctx)
	if err != nil {
		return nil, 0, err
	}
	defer done()
	guest, err := self.room.checkout(ctx, self.tree, tree)
	if err != nil {
		return nil, 0, err
	}
	defer guest.Close()
	return self.room.runCheck(ctx, guest, self.target.Template, check, pin, env)
}

// See templateFixer.
func (self *templateRoomRun) Fixes() bool { return false }

// None is made in the room.
func (self *templateRoomRun) Fix(ctx context.Context, request ProgramTemplateFixRequest) (map[string]string, error) {
	return nil, ErrProgramTemplateUnavailable
}

// Not told by the room, which makes no fix.
func (self *templateRoomRun) RegressionFailures(ctx context.Context, base map[string]string, candidate map[string]string) (map[string]bool, error) {
	return nil, ErrProgramTemplateUnavailable
}

// Not told by the room, which makes no fix.
func (self *templateRoomRun) FinishEvidence(ctx context.Context, base map[string]string, candidate map[string]string) (ProgramTemplateFinishEvidence, error) {
	return ProgramTemplateFinishEvidence{}, ErrProgramTemplateUnavailable
}

// What a run found is in the program's sealed version already. Only a proposed change would be kept beside it.
func (self *templateRoomRun) Retain(ctx context.Context, target ProgramTemplateCheckout, review *ProgramTemplateRunReview) error {
	if target != self.target || review == nil || review.Candidate != nil {
		return ErrProgramStandingNotCovered
	}
	return ctx.Err()
}

// Ends the run and what it has open.
func (self *templateRoomRun) Close() error {
	self.lock.Lock()
	defer self.lock.Unlock()
	self.closed = true
	self.room.forget(self)
	return nil
}
