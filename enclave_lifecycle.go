//go:build !ios_extension && !sidecar_http

// The approving device's enclave removal (§11.11, §16.3 kind 22).
// A retry reconciles the same incarnation, including when the settings
// have already been erased but card retirement has not completed.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A stable effect target. The name is for people and never addresses a stop.
type EnclaveLifecycleTarget struct {
	EnclaveId   Id     `json:"enclave_id"`
	SidecarId   Id     `json:"sidecar_id"`
	Incarnation uint64 `json:"incarnation"`
}

// The durable facts outside the settings store. Known is false if the
// device cannot account for the exact target, including its retired cards.
type EnclaveRemovalStatus struct {
	Known        bool
	Revoked      bool
	VmGone       bool
	CardsRetired bool
	// The room is still on its way to running, and the device launching it may yet admit its guest.
	Starting bool
}

// The approving device and its independently readable effects. Each write
// is conditional on the target and idempotent under the approved effect key.
// Revocation leaves the addresses to their existing tombstones.
type EnclaveLifecycle struct {
	Sidecar *Sidecar
	Store   *EnclaveSettingsStore
	// The same current card the person saw. Keep the cause in the local
	// record alone. The provider receives only the exact target.
	Keeper      *EnclaveKeeper
	RecordStop  func(context.Context, EnclaveLifecycleTarget, EnclaveStopRecord) error
	RequestStop func(context.Context, EnclaveLifecycleTarget) error
	// The device's approved start through the normal kind 19 provisioning
	// flow, which commits a new identity and incarnation before returning.
	RequestStart func(context.Context, EnclaveLifecycleTarget) (EnclaveLifecycleTarget, error)
	// Waits for the signed deletion decision for these exact kind 22 bytes.
	DecideRemoval func(context.Context, []byte) (*bridge.Signed, error)
	Status        func(context.Context, EnclaveLifecycleTarget) (EnclaveRemovalStatus, error)
	// The removal's: every incarnation still admitted, and a mail indexer's designation.
	Revoke func(context.Context, EnclaveLifecycleTarget, []byte) error
	// A start's: the incarnations alone, whose designation the next one goes on under. Nil where Revoke does no more.
	sweep   func(context.Context, EnclaveLifecycleTarget, []byte) error
	Destroy func(context.Context, EnclaveLifecycleTarget, []byte) error
	Retire  func(context.Context, EnclaveLifecycleTarget, []byte) error
	// Revokes, as far as it can, what a person's stop ended without its own revocation. The provisioner sets it.
	settleStopped func(context.Context, EnclaveLifecycleTarget)
	// Only the installed provisioning host supplies these: what closes a launch cut off before its settings said that it
	// ran, what revokes a guest whose room ended before it could itself, and what revokes one admitted after its enclave
	// was removed, given the enclaves whose settings stand (enclave_provision_recover.go).
	finish        func(context.Context, Id) error
	revokeEnded   func(context.Context, Id) error
	revokeRemoved func(context.Context, []Id) error
	// And what records a removal under its approval, before the settings that name the enclave are erased.
	recordRemoval func(context.Context, EnclaveLifecycleTarget, Id) error
}

// Partial completion remains uncertain under the same effect key.
var ErrEnclaveRemovalPending = errors.New("enclave removal is not confirmed complete")

// Builds the review only from the current file. A newly admitted incarnation
// requires a new review.
func (self *EnclaveLifecycle) RemovalPlan(ctx context.Context, enclaveId Id) (*StoredCanonicalAction, error) {
	if self == nil || self.Store == nil {
		return nil, ErrEnclaveSettingsUnavailable
	}
	read, err := self.Store.Read(ctx, enclaveId)
	if err != nil {
		return nil, err
	}
	return enclaveRemovalPlan(read.File, self.Store.settings)
}

// Bootstrap names the provisioning device. The distinct identity admitted
// in step 7 is the subject of lifecycle operations, including revocation.
func enclaveAdmittedTarget(file *EnclaveSettingsFile, settings *EnclaveSettings) (EnclaveLifecycleTarget, *protocol.EnclaveBootstrap, error) {
	if file == nil || len(file.Incarnations) == 0 || settings == nil {
		return EnclaveLifecycleTarget{}, nil, ErrEnclaveSettingsUnavailable
	}
	current := file.Incarnations[len(file.Incarnations)-1]
	if current == nil || current.Step < EnclaveStepAdmitted || current.SidecarId == nil || *current.SidecarId == (Id{}) {
		return EnclaveLifecycleTarget{}, nil, ErrEnclaveSettingsUnavailable
	}
	return enclaveSavedTarget(file, current, *current.SidecarId, settings)
}

// current of file as the subject sidecarId, which is never the device that provisioned it.
func enclaveSavedTarget(file *EnclaveSettingsFile, current *EnclaveProvisionState, sidecarId Id, settings *EnclaveSettings) (EnclaveLifecycleTarget, *protocol.EnclaveBootstrap, error) {
	bootstrap, err := ParseEnclaveBootstrap(current.Bootstrap, settings.Formats)
	role, known := enclaveSettingsRole(file.Role)
	if err != nil || !known || bootstrap.GetRole() != role || bootstrap.GetIncarnation() != current.Incarnation ||
		!bytes.Equal(bootstrap.GetEnclaveId(), file.EnclaveId.Bytes()) ||
		bytes.Equal(bootstrap.GetSidecarId(), sidecarId.Bytes()) {
		return EnclaveLifecycleTarget{}, nil, ErrEnclaveSettingsConflict
	}
	return EnclaveLifecycleTarget{EnclaveId: file.EnclaveId, Incarnation: current.Incarnation, SidecarId: sidecarId}, bootstrap, nil
}

// What a removal addresses (§11.11). It is the newest incarnation as the sidecar it was admitted as. One whose launch
// ended before its admission is addressed as the last sidecar the settings name, and where they name none as the
// enclave's own id: nothing of it was ever admitted, so only its settings and the broker's record remain.
func enclaveRemovalSubject(file *EnclaveSettingsFile, settings *EnclaveSettings) (EnclaveLifecycleTarget, *protocol.EnclaveBootstrap, error) {
	if file == nil || len(file.Incarnations) == 0 || settings == nil || file.Incarnations[len(file.Incarnations)-1] == nil {
		return EnclaveLifecycleTarget{}, nil, ErrEnclaveSettingsUnavailable
	}
	last := file.Incarnations[len(file.Incarnations)-1]
	if last.Step >= EnclaveStepAdmitted {
		return enclaveAdmittedTarget(file, settings)
	}
	subject := file.EnclaveId
	for _, state := range slices.Backward(file.Incarnations) {
		if state != nil && state.SidecarId != nil && *state.SidecarId != (Id{}) {
			subject = *state.SidecarId
			break
		}
	}
	return enclaveSavedTarget(file, last, subject, settings)
}

// The canonical action covers both the stable enclave and the device it runs on.
func enclaveRemovalPlan(file *EnclaveSettingsFile, settings *EnclaveSettings) (*StoredCanonicalAction, error) {
	current, _, err := enclaveRemovalSubject(file, settings)
	if err != nil {
		return nil, err
	}
	return NewCanonicalAction(&protocol.CanonicalAction{
		Kind: uint32(SidecarActionEnclaveDelete), Subject: current.SidecarId.Bytes(),
		Enclave: &protocol.EnclaveFields{
			EnclaveId: file.EnclaveId.Bytes(), Incarnation: current.Incarnation,
			Name: file.Name, Shape: file.Shape, Provider: file.Provider, Label: file.Label,
		},
	})
}

// Rebuilds the target from the actual decision bytes. Never use a caller's
// parsed fields or a name to address a replacement.
func enclaveRemovalTarget(canonical []byte) (EnclaveLifecycleTarget, error) {
	stored, err := ParseStoredCanonicalAction(canonical)
	if err != nil {
		return EnclaveLifecycleTarget{}, err
	}
	action := stored.Action
	enclaveId, err := IdFromBytes(action.GetEnclave().GetEnclaveId())
	if err != nil || enclaveId == (Id{}) || action.GetKind() != uint32(SidecarActionEnclaveDelete) {
		return EnclaveLifecycleTarget{}, ErrSidecarActionInvalid
	}
	sidecarId, err := IdFromBytes(action.GetSubject())
	if err != nil || sidecarId == (Id{}) || action.GetEnclave().GetIncarnation() == 0 {
		return EnclaveLifecycleTarget{}, ErrSidecarActionInvalid
	}
	return EnclaveLifecycleTarget{
		EnclaveId: enclaveId, SidecarId: sidecarId, Incarnation: action.GetEnclave().GetIncarnation(),
	}, nil
}

// Every effect and its lookup must be present before a use can be reserved.
func (self *EnclaveLifecycle) removalAvailable() bool {
	return self != nil && self.Sidecar != nil && self.Store != nil && self.Status != nil &&
		self.Revoke != nil && self.Destroy != nil && self.Retire != nil
}

// Installs reconciliation before any request can reserve a use.
func (self *EnclaveLifecycle) RegisterRemoval() (func(), error) {
	if !self.removalAvailable() {
		return nil, ErrEnclaveSettingsUnavailable
	}
	return self.Sidecar.RegisterEffectLookup(SidecarActionEnclaveDelete, self.LookupRemoval), nil
}

// A confirmed review enters the normal approval gate on the approving
// device. There is no independent removal path under a standing grant.
func (self *EnclaveLifecycle) Remove(ctx context.Context, canonical []byte, origin SidecarActOrigin, decision *bridge.Signed) error {
	if !self.removalAvailable() || origin != SidecarActConfirmed {
		return ErrSidecarGateDenied
	}
	stored, err := ParseStoredCanonicalAction(canonical)
	if err != nil {
		return err
	}
	target, err := enclaveRemovalTarget(stored.Bytes)
	if err != nil {
		return err
	}
	action, err := NewSidecarAction(stored, SidecarRiskHigh, SidecarRiskNormal, nil, nil)
	if err != nil {
		return err
	}
	action.Effect = &enclaveRemovalEffect{lifecycle: self, canonical: bytes.Clone(stored.Bytes), target: target}
	if err := self.Sidecar.Authorize(ctx, action, decision); err != nil {
		return err
	}
	switch outcome := action.Outcome; {
	case outcome != nil && outcome.State == ApprovalOutcomeDone:
		return nil
	case outcome != nil && outcome.Err != nil && !errors.Is(outcome.Err, ErrEnclaveRemovalPending):
		// in words alone: whatever stopped it, the same use finishes the removal
		return fmt.Errorf("%w: %v", ErrEnclaveRemovalPending, outcome.Err)
	}
	return ErrEnclaveRemovalPending
}

// A use bound to a single review. The store itself checks the writing
// device and compares its read's version before removing the file.
type enclaveRemovalEffect struct {
	lifecycle *EnclaveLifecycle
	canonical []byte
	target    EnclaveLifecycleTarget
}

// Verifies the removal in order. An erased file has a removal version,
// distinct from a file that never existed or could not be read.
func (self *enclaveRemovalEffect) observe(ctx context.Context) (*EnclaveSettingsRead, EnclaveRemovalStatus, error) {
	read, err := self.lifecycle.Store.Read(ctx, self.target.EnclaveId)
	if err != nil {
		return nil, EnclaveRemovalStatus{}, err
	}
	if read.Version == 0 {
		return nil, EnclaveRemovalStatus{}, ErrEnclaveSettingsUnavailable
	}
	if read.File != nil {
		expected, err := enclaveRemovalPlan(read.File, self.lifecycle.Store.settings)
		if err != nil || !bytes.Equal(self.canonical, expected.Bytes) {
			return nil, EnclaveRemovalStatus{}, ErrEnclaveSettingsConflict
		}
	}
	status, err := self.lifecycle.Status(ctx, self.target)
	if err != nil {
		return nil, EnclaveRemovalStatus{}, err
	}
	if !status.Known || (read.File == nil && (!status.Revoked || !status.VmGone)) {
		return nil, EnclaveRemovalStatus{}, ErrEnclaveRemovalPending
	}
	return read, status, nil
}

// Each successful write must become independently observable before the
// next one. A partial failure leaves the same use available for recovery.
func (self *enclaveRemovalEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	spend, ok := ApprovalSpendFromContext(ctx)
	if !ok || spend.ApprovalId == (Id{}) || len(effectKey) != sha256.Size || len(spend.Decisions) == 0 || !bytes.Equal(spend.Action, self.canonical) {
		return nil, ErrSidecarEffectNotDone
	}
	read, status, err := self.observe(ctx)
	if err != nil {
		return nil, err
	}
	if !status.Revoked {
		if err := self.lifecycle.Revoke(ctx, self.target, bytes.Clone(effectKey)); err != nil {
			return nil, err
		}
		read, status, err = self.observe(ctx)
		if err != nil {
			return nil, err
		}
		if !status.Revoked {
			return nil, ErrEnclaveRemovalPending
		}
	}
	if !status.VmGone {
		if err := self.lifecycle.Destroy(ctx, self.target, bytes.Clone(effectKey)); err != nil {
			return nil, err
		}
		read, status, err = self.observe(ctx)
		if err != nil {
			return nil, err
		}
		if !status.Revoked || !status.VmGone {
			return nil, ErrEnclaveRemovalPending
		}
	}
	// the settings go last: they are what a removal cut off here is asked for again by
	if !status.CardsRetired {
		if err := self.lifecycle.Retire(ctx, self.target, bytes.Clone(effectKey)); err != nil {
			return nil, err
		}
	}
	if read.File != nil {
		if self.lifecycle.recordRemoval != nil {
			if err := self.lifecycle.recordRemoval(ctx, self.target, spend.ApprovalId); err != nil {
				return nil, err
			}
		}
		if _, err := self.lifecycle.Store.Remove(ctx, read); err != nil {
			return nil, err
		}
	}
	result, err := self.lifecycle.LookupRemoval(ctx, self.canonical, effectKey)
	if err != nil {
		return nil, err
	}
	if result.State != ApprovalOutcomeDone {
		return nil, ErrEnclaveRemovalPending
	}
	return result.EffectRef, nil
}

// Reconciliation only reads. No subset proves success, and no missing
// evidence proves that nothing happened.
func (self *EnclaveLifecycle) LookupRemoval(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
	target, err := enclaveRemovalTarget(canonical)
	if err != nil {
		return nil, err
	}
	pending := &SidecarOutcome{State: ApprovalOutcomeUncertain}
	if len(effectKey) != sha256.Size {
		return pending, nil
	}
	effect := enclaveRemovalEffect{lifecycle: self, canonical: canonical, target: target}
	read, status, err := effect.observe(ctx)
	if err != nil {
		pending.Err = err
		return pending, nil
	}
	if read.File != nil || !status.Revoked || !status.VmGone || !status.CardsRetired {
		return pending, nil
	}
	return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: target.EnclaveId.Bytes()}, nil
}

// Refreshes the card on the acting device. A replacement cannot inherit
// the person's confirmation for its predecessor.
func (self *EnclaveLifecycle) confirmedCard(ctx context.Context, target EnclaveLifecycleTarget, origin SidecarActOrigin) (*EnclaveKeeperCard, error) {
	if self == nil || self.Store == nil || self.Keeper == nil || self.Keeper.Store != self.Store || origin != SidecarActConfirmed {
		return nil, ErrSidecarGateDenied
	}
	card, err := self.Keeper.Card(ctx, target.EnclaveId)
	if err != nil {
		return nil, err
	}
	if card.Target != target {
		return nil, ErrEnclaveSettingsConflict
	}
	return card, ctx.Err()
}

// The person's stop, including confirmation of a run's request. The daemon
// observes that exact stop and signs its own revocation. No settings or
// cards are erased here, and no run can stop the network indexer.
func (self *EnclaveLifecycle) Stop(ctx context.Context, target EnclaveLifecycleTarget, origin SidecarActOrigin, reason EnclaveStopRecord) error {
	card, err := self.confirmedCard(ctx, target, origin)
	if err != nil {
		return err
	}
	if err := self.stopReviewed(ctx, target, card, reason, nil); err != nil {
		return err
	}
	if self.settleStopped != nil {
		self.settleStopped(ctx, target)
	}
	return nil
}

// The run path checks its own permission again immediately before
// each effect. It signs no revocation: the admitted guest does, or a
// person's own device once the machine is gone.
func (self *EnclaveLifecycle) stopReviewed(ctx context.Context, target EnclaveLifecycleTarget, card *EnclaveKeeperCard, reason EnclaveStopRecord, current func() bool) error {
	if card == nil || card.Target != target || ctx.Err() != nil {
		return ErrSidecarGateDenied
	}
	if !card.CanStop || (self.RecordStop == nil && self.Sidecar == nil) || self.RequestStop == nil {
		return ErrSidecarGateDenied
	}
	switch reason.Cause {
	case EnclaveStopPerson:
		if reason != (EnclaveStopRecord{Cause: EnclaveStopPerson}) {
			return ErrSidecarActionInvalid
		}
	case EnclaveStopRun:
		if card.Indexer || reason.RunId == (Id{}) || reason.RunName == "" {
			return ErrSidecarActionInvalid
		}
	default:
		return ErrSidecarActionInvalid
	}
	recordStop := self.RecordStop
	if recordStop == nil {
		recorder, err := self.Sidecar.EnclaveRecorder(self.Store)
		if err != nil {
			return err
		}
		recordStop = recorder.Stop
	}
	if current != nil && !current() {
		return ErrSidecarGateDenied
	}
	if err := recordStop(ctx, target, reason); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if current != nil && !current() {
		return ErrSidecarGateDenied
	}
	return self.RequestStop(ctx, target)
}

// Starting a stopped enclave is a new provisioning. A response naming
// the old incarnation, its device, or another enclave is no success.
func (self *EnclaveLifecycle) Start(ctx context.Context, target EnclaveLifecycleTarget, origin SidecarActOrigin) (EnclaveLifecycleTarget, error) {
	card, err := self.confirmedCard(ctx, target, origin)
	if err != nil {
		return EnclaveLifecycleTarget{}, err
	}
	if !card.CanStart || self.RequestStart == nil {
		return EnclaveLifecycleTarget{}, ErrSidecarGateDenied
	}
	next, err := self.RequestStart(ctx, target)
	if err != nil {
		return EnclaveLifecycleTarget{}, err
	}
	if next.EnclaveId != target.EnclaveId || next.Incarnation <= target.Incarnation ||
		next.SidecarId == (Id{}) || next.SidecarId == target.SidecarId {
		return EnclaveLifecycleTarget{}, ErrEnclaveSettingsConflict
	}
	return next, nil
}

// The terminal or app's confirmation of a stop or removal. The same stable
// id can acquire a new incarnation, and every field is checked again.
type EnclaveLifecycleReview struct {
	Target   EnclaveLifecycleTarget `json:"target"`
	Name     string                 `json:"name"`
	Role     string                 `json:"role"`
	Provider string                 `json:"provider"`
	Shape    string                 `json:"shape"`
	Label    string                 `json:"label"`
	Remove   bool                   `json:"remove"`
}

// Resolve the operation on the member's device. The caller supplies no
// machine address, administrative role, keeper identity or provider action.
func (self *EnclaveLifecycle) ReviewChange(ctx context.Context, id Id, remove bool) (*EnclaveLifecycleReview, error) {
	review, _, err := self.change(ctx, id, remove)
	return review, err
}

// The signed removal review stays local. A stop signs no deletion decision.
func (self *EnclaveLifecycle) change(ctx context.Context, id Id, remove bool) (*EnclaveLifecycleReview, *StoredCanonicalAction, error) {
	if self == nil || self.Store == nil || self.Keeper == nil || self.Keeper.Store != self.Store {
		return nil, nil, ErrEnclaveSettingsUnavailable
	}
	if self.finish != nil {
		if err := self.finish(ctx, id); err != nil {
			return nil, nil, err
		}
	}
	read, err := self.Store.Read(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	file := read.File
	if remove && file != nil {
		if _, _, err := enclaveKeeperTarget(file, self.Store.settings); errors.Is(err, ErrEnclaveSettingsUnavailable) {
			return self.changeUnran(ctx, file)
		}
	}
	// one that was admitted and never said that it runs may run all the same, and can be stopped
	target, _, err := enclaveAdmittedTarget(file, self.Store.settings)
	if err != nil {
		return nil, nil, err
	}
	card, err := self.Keeper.Card(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	if card.Target != target {
		return nil, nil, ErrEnclaveSettingsConflict
	}
	review := &EnclaveLifecycleReview{
		Target: target, Name: file.Name, Role: file.Role, Shape: file.Shape,
		Provider: file.Provider, Label: file.Label, Remove: remove,
	}
	if !remove {
		if !card.CanStop || self.RequestStop == nil || (self.RecordStop == nil && self.Sidecar == nil) {
			return nil, nil, ErrSidecarGateDenied
		}
		return review, nil, nil
	}
	if !card.CanRemove || !self.removalAvailable() || self.DecideRemoval == nil {
		return nil, nil, ErrSidecarGateDenied
	}
	action, err := enclaveRemovalPlan(file, self.Store.settings)
	if err != nil {
		return nil, nil, err
	}
	return review, action, nil
}

// The removal of an enclave whose newest incarnation never ran, which no keeper's card covers: its launch failed or was
// cut off. It takes the same device, the same administrator for the network's indexer and the same signed decision as
// any removal, and waits for a room still on its way, which ends at its timeout where nobody finishes it.
func (self *EnclaveLifecycle) changeUnran(ctx context.Context, file *EnclaveSettingsFile) (*EnclaveLifecycleReview, *StoredCanonicalAction, error) {
	if !self.removalAvailable() || self.DecideRemoval == nil {
		return nil, nil, ErrSidecarGateDenied
	}
	place, err := self.Store.place()
	if err != nil {
		return nil, nil, err
	}
	if !place.authority.ConfigWriter(place.sidecarId, place.memberId) {
		return nil, nil, ErrEnclaveSettingsWriter
	}
	allowed := place.authority.ApprovalCapable(place.sidecarId)
	if file.Role == "indexer" {
		state, err := self.Sidecar.verifiedConfigState()
		if err != nil {
			return nil, nil, err
		}
		_, _, administrator := enclaveIndexerAdministrator(state, place.sidecarId, self.Sidecar.clock.Now().UnixMilli())
		allowed = allowed && administrator
	}
	if !allowed {
		return nil, nil, ErrSidecarGateDenied
	}
	target, _, err := enclaveRemovalSubject(file, self.Store.settings)
	if err != nil {
		return nil, nil, err
	}
	status, err := self.Status(ctx, target)
	if err != nil {
		return nil, nil, err
	}
	if !status.Known {
		return nil, nil, ErrSidecarGateDenied
	}
	if status.Starting {
		return nil, nil, ErrEnclaveLaunchPending
	}
	action, err := enclaveRemovalPlan(file, self.Store.settings)
	if err != nil {
		return nil, nil, err
	}
	return &EnclaveLifecycleReview{
		Target: target, Name: file.Name, Role: file.Role, Shape: file.Shape,
		Provider: file.Provider, Label: file.Label, Remove: true,
	}, action, nil
}

// Removal requires a signed decision in addition to the local confirmation.
// A normal stop records the person's reason and preserves their settings.
func (self *EnclaveLifecycle) ConfirmChange(ctx context.Context, review EnclaveLifecycleReview, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarGateDenied
	}
	current, action, err := self.change(ctx, review.Target.EnclaveId, review.Remove)
	if err != nil {
		return err
	}
	if review != *current {
		return ErrEnclaveSettingsConflict
	}
	if !review.Remove {
		return self.Stop(ctx, review.Target, origin, EnclaveStopRecord{Cause: EnclaveStopPerson})
	}
	decision, err := self.DecideRemoval(ctx, bytes.Clone(action.Bytes))
	if err != nil {
		return err
	}
	if decision == nil {
		return ErrSidecarGateDenied
	}
	latest, approved, err := self.change(ctx, review.Target.EnclaveId, true)
	if err != nil {
		return err
	}
	if *latest != review || !bytes.Equal(approved.Bytes, action.Bytes) {
		return ErrEnclaveSettingsConflict
	}
	return self.Remove(ctx, action.Bytes, origin, decision)
}
