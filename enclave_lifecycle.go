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

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A stable effect target. The name is for people and never addresses a stop.
type EnclaveLifecycleTarget struct {
	EnclaveId   Id
	SidecarId   Id
	Incarnation uint64
}

// The durable facts outside the settings store. Known is false if the
// device cannot account for the exact target, including its retired cards.
type EnclaveRemovalStatus struct {
	Known        bool
	Revoked      bool
	VmGone       bool
	CardsRetired bool
}

// The approving device and its independently readable effects. Each write
// is conditional on the target and idempotent under the approved effect key.
// Revocation leaves the addresses to their existing tombstones.
type EnclaveLifecycle struct {
	Sidecar *Sidecar
	Store   *EnclaveSettingsStore
	Status  func(context.Context, EnclaveLifecycleTarget) (EnclaveRemovalStatus, error)
	Revoke  func(context.Context, EnclaveLifecycleTarget, []byte) error
	Destroy func(context.Context, EnclaveLifecycleTarget, []byte) error
	Retire  func(context.Context, EnclaveLifecycleTarget, []byte) error
}

// Partial completion remains uncertain under the same effect key.
var ErrEnclaveRemovalPending = errors.New("enclave removal is not confirmed complete")

// Builds the review only from the current file. A newly admitted incarnation
// requires a new review. An incomplete first provisioning has no subject yet.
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

// The canonical action covers both the stable enclave and the device it runs on.
func enclaveRemovalPlan(file *EnclaveSettingsFile, settings *EnclaveSettings) (*StoredCanonicalAction, error) {
	if file == nil || len(file.Incarnations) == 0 {
		return nil, ErrEnclaveSettingsUnavailable
	}
	current := file.Incarnations[len(file.Incarnations)-1]
	if current.Step < EnclaveStepAdmitted || current.SidecarId == nil || *current.SidecarId == (Id{}) {
		return nil, ErrEnclaveSettingsUnavailable
	}
	bootstrap, err := ParseEnclaveBootstrap(current.Bootstrap, settings.Formats)
	if err != nil || !bytes.Equal(bootstrap.GetSidecarId(), current.SidecarId.Bytes()) {
		return nil, ErrEnclaveSettingsConflict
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
	if action.Outcome == nil || action.Outcome.State != ApprovalOutcomeDone {
		return ErrEnclaveRemovalPending
	}
	return nil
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
	if read.File != nil {
		if _, err := self.lifecycle.Store.Remove(ctx, read); err != nil {
			return nil, err
		}
	}
	if !status.CardsRetired {
		if err := self.lifecycle.Retire(ctx, self.target, bytes.Clone(effectKey)); err != nil {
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
