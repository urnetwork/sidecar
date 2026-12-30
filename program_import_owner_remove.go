//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A signed kind 22 decision retires one admitted guest and its snapshot.
// Losing a response or a vault append leaves the predecessor quarantined.
package sidecar

import (
	"bytes"
	"context"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

var _ ProgramImportRemovalHost = (*programImportOwner)(nil)

// One synchronous callback may present this decision at the ordinary
// device gate. Nothing is written by the callback before authorization.
type programImportRemovalGrant struct {
	owner     *programImportOwner
	entryId   Id
	target    EnclaveLifecycleTarget
	canonical []byte
	decision  *bridge.Signed
}

// Select the current enrollment and signed program again for each step.
func (self *programImportOwner) removalAction(ctx context.Context, entryId Id) (*programImportFacts, *StoredCanonicalAction, *ProgramImportProgress, error) {
	if entryId == (Id{}) {
		return nil, nil, nil, ErrProgramImportChanged
	}
	install, err := self.installation(ctx, entryId, Id{}, ProgramSha256{})
	if err != nil {
		return nil, nil, nil, err
	}
	receipt := install.receipt
	facts, err := self.importFacts(ctx, receipt, self.importClock().Now().UTC().Format("2006-01"))
	if err != nil {
		return nil, nil, nil, err
	}
	if !facts.card.CanRemove || !facts.lifecycle.removalAvailable() || facts.lifecycle.DecideRemoval == nil {
		return nil, nil, nil, ErrSidecarGateDenied
	}
	plan, err := facts.lifecycle.RemovalPlan(ctx, facts.target.EnclaveId)
	if err != nil {
		return nil, nil, nil, err
	}
	target, err := enclaveRemovalTarget(plan.Bytes)
	subject, _, subjectErr := enclaveRemovalSubject(facts.read.File, facts.lifecycle.Store.settings)
	if err != nil || subjectErr != nil || target != subject || target.SidecarId != facts.target.SidecarId {
		return nil, nil, nil, ErrProgramImportChanged
	}
	facts.removal = target
	return facts, plan, receipt, self.checkLiveEntry(ctx, receipt)
}

// A caller cannot supply the subject, replacement, or enclave fields.
func (self *programImportOwner) ImportTarget(ctx context.Context, ref *ProgramImportReference) (*ProgramRemoveTarget, error) {
	if err := self.liveCurrent(ctx); err != nil {
		return nil, err
	}
	version, err := self.settings.importVersion(ctx, ref)
	if err != nil || version == nil {
		return nil, ErrProgramImportChanged
	}
	facts, action, _, err := self.removalAction(ctx, version.EntryId)
	if err != nil {
		return nil, err
	}
	return &ProgramRemoveTarget{EntryId: version.EntryId, Subject: facts.target.SidecarId, Enclave: action.Action.GetEnclave()}, nil
}

// Reserve the exact approved bytes only for the duration of this call.
// The member's ordinary lifecycle still has to spend the signed decision.
func (self *programImportOwner) ApproveImportRemoval(ctx context.Context, entryId Id, action *StoredCanonicalAction, use func(*StoredCanonicalAction) error) error {
	if use == nil || action == nil {
		return ErrProgramImportChanged
	}
	facts, plan, _, err := self.removalAction(ctx, entryId)
	if err != nil {
		return err
	}
	if !bytes.Equal(plan.Bytes, action.Bytes) {
		return ErrProgramImportChanged
	}
	decision, err := facts.lifecycle.DecideRemoval(ctx, bytes.Clone(plan.Bytes))
	if err != nil {
		return err
	}
	if decision == nil {
		return ErrSidecarGateDenied
	}
	grant := &programImportRemovalGrant{owner: self, entryId: entryId, target: facts.removal, canonical: bytes.Clone(plan.Bytes), decision: decision}
	self.live.stateLock.Lock()
	if self.live.removal != nil {
		self.live.stateLock.Unlock()
		return ErrProgramImportChanged
	}
	self.live.removal = grant
	self.live.stateLock.Unlock()
	defer func() {
		self.live.stateLock.Lock()
		defer self.live.stateLock.Unlock()
		if self.live.removal == grant {
			self.live.removal = nil
		}
	}()
	if err := self.liveCurrent(ctx); err != nil {
		return err
	}
	return use(plan)
}

// Consume the local decision exactly once. Wrap the device's first
// post-authorization observation so the sealed tombstone reaches disk
// before any revocation, destruction or settings removal.
func (self *programImportOwner) DeleteImport(ctx context.Context, entryId Id, before, removed *ProgramImportReference, action *StoredCanonicalAction) error {
	if action == nil || removed == nil || !removed.Removed || !validImportTransition(before, removed) {
		return ErrProgramImportChanged
	}
	facts, expected, receipt, err := self.removalAction(ctx, entryId)
	if err != nil {
		return err
	}
	digest, err := before.reviewIdentity()
	installed, readErr := receipt.Reference.reviewIdentity()
	if err != nil || readErr != nil || digest != installed || !bytes.Equal(expected.Bytes, action.Bytes) {
		return ErrProgramImportChanged
	}
	grant := func() *programImportRemovalGrant {
		self.live.stateLock.Lock()
		defer self.live.stateLock.Unlock()
		g := self.live.removal
		if g == nil || g.owner != self || g.entryId != entryId || g.target != facts.removal || !bytes.Equal(g.canonical, expected.Bytes) {
			return nil
		}
		self.live.removal = nil
		return g
	}()
	if grant == nil {
		return ErrSidecarGateDenied
	}
	lifecycle := *facts.lifecycle
	status := lifecycle.Status
	staged := false
	lifecycle.Status = func(ctx context.Context, target EnclaveLifecycleTarget) (EnclaveRemovalStatus, error) {
		if target != grant.target {
			return EnclaveRemovalStatus{}, ErrProgramImportChanged
		}
		observed, err := status(ctx, target)
		if err != nil || !observed.Known || staged {
			return observed, err
		}
		spend, ok := ApprovalSpendFromContext(ctx)
		if !ok || spend.ApprovalId == (Id{}) || !bytes.Equal(spend.Action, grant.canonical) || len(spend.Decisions) == 0 {
			return EnclaveRemovalStatus{}, ErrSidecarGateDenied
		}
		if err := self.checkLiveEntry(ctx, receipt); err != nil {
			return EnclaveRemovalStatus{}, err
		}
		if err := self.stageImportRemoval(ctx, entryId, before.clone(), removed.clone()); err != nil {
			return EnclaveRemovalStatus{}, err
		}
		staged = true
		return observed, nil
	}
	if err := lifecycle.Remove(ctx, grant.canonical, SidecarActConfirmed, grant.decision); err != nil {
		return err
	}
	if !staged {
		return ErrEnclaveRemovalPending
	}
	if err := self.liveCurrent(ctx); err != nil {
		return err
	}
	if err := self.provider.importErase(ctx, grant.target, facts.observation.snapshot); err != nil {
		return err
	}
	self.live.stateLock.Lock()
	delete(self.live.programIdControls, receipt.programId)
	delete(self.live.programIdPulls, receipt.programId)
	self.live.stateLock.Unlock()
	return self.liveCurrent(ctx)
}
