//go:build !ios_extension && !sidecar_http && !js

// Native access to the member's standing instructions. Each operation uses a
// single owner: an app's active member replica, or the desktop daemon's
// standing config follower and attached EVS component, with its identity,
// verified config pin and vault.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Native settings share the paired-daemon vocabulary across app targets.
const (
	HarnessDaemonMethodInstructionsShow = "harness.instructions.show"
	HarnessDaemonMethodInstructionsSet  = "harness.instructions.set"
)

// The network selected for a standing-instructions read.
type HarnessInstructionsShowParams struct {
	Network string `json:"network,omitempty"`
}

// The editor's vault, its starting text and the confirmed replacement.
type HarnessInstructionsSetParams struct {
	Network        string                   `json:"network,omitempty"`
	VaultId        Id                       `json:"vault"`
	Before         *string                  `json:"before"`
	Text           *string                  `json:"text"`
	BeforeParallel *HarnessParallelDefaults `json:"before_parallel,omitempty"`
	Parallel       *HarnessParallelDefaults `json:"parallel,omitempty"`
	BeforeDeadline *HarnessDeadlineDefaults `json:"before_deadline,omitempty"`
	Deadline       *HarnessDeadlineDefaults `json:"deadline,omitempty"`
}

// The owner of one native read or write of the instructions and how to check it still holds.
type harnessInstructionsOwner struct {
	scope safetyApprovalScope
	// the daemon's EVS client view, observed outside enrollLock since its getters can wait; nil for an app's replica
	observe func(safetyApprovalScope) error
	// rechecks the identity, lifetime and authority under enrollLock
	check func(safetyApprovalScope) error
}

// Takes the owner this Sidecar reads its member vault through now, as the approvals settings do
// (safetyApprovalSettingsHere; DESIGN-COMPUTE §33.7's every run, in both modes): its native replica where it runs one
// (an app's), else the daemon's standing follower and its attached EVS component. A daemon opens no replica.
func (self *Sidecar) harnessInstructionsOwner() (*harnessInstructionsOwner, error) {
	if self.MemberReplica() != nil {
		scope, err := self.safetyApprovalScope()
		if err != nil {
			return nil, err
		}
		return &harnessInstructionsOwner{scope: scope, check: self.checkSafetyApprovalScope}, nil
	}
	scope, err := self.daemonSafetyApprovalScope()
	if err != nil {
		return nil, err
	}
	return &harnessInstructionsOwner{scope: scope, observe: self.observeDaemonApprovalEvs, check: self.checkDaemonSafetyApprovalScope}, nil
}

// Checks the owner around sign, which runs under enrollLock between two checks; a nil sign checks once.
func (self *Sidecar) withHarnessInstructionsBinding(ctx context.Context, owner *harnessInstructionsOwner, sign func() error) error {
	if owner.observe != nil {
		if err := owner.observe(owner.scope); err != nil {
			return err
		}
	}
	return self.withSafetyApprovalWriteBinding(ctx, owner.scope, owner.check, nil, sign)
}

// Cancels the operation when the owner, its lifetime or its follower's standing ends.
func (self *Sidecar) harnessInstructionsOwnerContext(ctx context.Context, owner *harnessInstructionsOwner) (context.Context, context.CancelFunc) {
	return self.harnessInstructionsContext(ctx, owner.scope.lifetime, owner.scope.instanceChanged, owner.scope.followerChanged)
}

// Pins a native read to the device's verified owner and committed enrollment.
func (self *Sidecar) harnessInstructionsReadBinding(ctx context.Context) (*harnessInstructionsReadBinding, error) {
	owner, err := self.harnessInstructionsOwner()
	if err != nil {
		return nil, err
	}
	scope := owner.scope
	readCtx, cancel := self.harnessInstructionsOwnerContext(ctx, owner)
	return &harnessInstructionsReadBinding{
		ctx: readCtx, cancel: cancel, sidecarId: scope.identity.SidecarId, state: scope.state, evs: scope.evs,
		check: func(checkRights func() error) error {
			return self.withHarnessInstructionsBinding(readCtx, owner, checkRights)
		},
	}, nil
}

// Saves a person-confirmed edit if the same vault still holds the editor's
// starting text. Empty text clears the key.
func (self *Sidecar) SetHarnessInstructions(ctx context.Context, args *MemberHarnessConfigUpdateArgs, vaultId Id, before, text string) error {
	if err := checkHarnessConfigConfirmation(args); err != nil {
		return err
	}
	change, err := harnessInstructionsChange(harnessInstructionsMaxByteCount(self.settings.ModelsKey), vaultId, before, text)
	if err != nil {
		return err
	}
	return self.saveHarnessPreferences(ctx, vaultId, harnessInstructionsAt(change, self.settings.ClockOrReal().Now()))
}

// Save the two confirmed parallel defaults in the current member vault.
func (self *Sidecar) SetHarnessParallelDefaults(ctx context.Context, args *MemberHarnessConfigUpdateArgs, vaultId Id, before, next HarnessParallelDefaults) error {
	if err := checkHarnessConfigConfirmation(args); err != nil {
		return err
	}
	change, err := harnessParallelDefaultsChange(vaultId, before, next)
	if err != nil {
		return err
	}
	return self.saveHarnessPreferences(ctx, vaultId, change)
}

// Save the personal deadline defaults shown by the same member's editor.
func (self *Sidecar) SetHarnessDeadlineDefaults(ctx context.Context, args *MemberHarnessConfigUpdateArgs, vaultId Id, before, next HarnessDeadlineDefaults) error {
	if err := checkHarnessConfigConfirmation(args); err != nil {
		return err
	}
	change, err := harnessDeadlineDefaultsChange(vaultId, before, next)
	if err != nil {
		return err
	}
	return self.saveHarnessPreferences(ctx, vaultId, change)
}

// Preserve identity, authority and vault across native preferences writes. A config that moves on under the write starts
// it over, whole (harnessConfigAct).
func (self *Sidecar) saveHarnessPreferences(ctx context.Context, vaultId Id, change MemberHarnessConfigChange) error {
	return self.harnessConfigAct(ctx, change, ErrHarnessInstructionsChanged, func(act *harnessConfigAct) (func() error, error) {
		owner, err := self.harnessInstructionsOwner()
		if err != nil {
			return nil, err
		}
		stands := func() error { return self.withHarnessInstructionsBinding(ctx, owner, nil) }
		if err := act.owns(owner.scope.identity); err != nil {
			return stands, err
		}
		owner.scope.sent = &act.sent
		return stands, self.saveHarnessPreferencesAs(ctx, owner, vaultId, act.change)
	})
}

// One attempt at a preferences write, all of it under owner's config.
func (self *Sidecar) saveHarnessPreferencesAs(ctx context.Context, owner *harnessInstructionsOwner, vaultId Id, change MemberHarnessConfigChange) error {
	store, err := self.MemberHarnessConfig()
	if err != nil {
		return err
	}
	place, defaults, err := store.place()
	if err != nil {
		return err
	}
	if defaults != nil {
		return ErrHarnessConfigNoVault
	}
	if !owner.scope.owns(place) {
		return fmt.Errorf("%w: the network's config moved on before the write", ErrHarnessConfigUnavailable)
	}
	if !place.authority.ApprovalCapable(place.sidecarId) {
		return fmt.Errorf("%w: this device is not approval-capable", ErrHarnessConfigRefused)
	}
	if place.vaultId != vaultId {
		return ErrHarnessInstructionsChanged
	}
	_, err = self.writeHarnessMemberFile(ctx, owner, store, place, MemberHarnessConfigPath, change)
	return err
}

// A memory write acquires a fresh owner and keeps its exact vault pin
// through the last submission. Other member fields use the same guard.
func (self *Sidecar) writeHarnessMemory(ctx context.Context, storage *harnessMemoryStore, change MemberHarnessConfigChange) (*MemberHarnessConfigRead, error) {
	owner, err := self.harnessInstructionsOwner()
	if err != nil {
		return nil, err
	}
	return self.writeHarnessMemberFile(ctx, owner, storage.store, storage.place, harnessMemoryPath, change)
}

// Bind every retry and signature to the same owner and config pin.
func (self *Sidecar) writeHarnessMemberFile(ctx context.Context, owner *harnessInstructionsOwner, store *MemberHarnessConfig, place *memberHarnessConfigPlace, path string, change MemberHarnessConfigChange) (*MemberHarnessConfigRead, error) {
	if !owner.scope.owns(place) {
		return nil, fmt.Errorf("%w: the network's config moved on before the write", ErrHarnessConfigUnavailable)
	}
	writeCtx, cancel := self.harnessInstructionsOwnerContext(ctx, owner)
	defer cancel()
	check := func() error {
		return self.withHarnessInstructionsBinding(writeCtx, owner, nil)
	}
	if err := check(); err != nil {
		return nil, err
	}
	guard := self.harnessInstructionsWriteGuard(writeCtx, cancel, owner, place.vaultId)
	return store.updateFileAt(writeCtx, place, path, func(config *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		if err := check(); err != nil {
			return nil, err
		}
		return change(config)
	}, guard)
}

// Checks the authorized vault, signer and pin at signing and again before each
// network submission, including after obtaining or renewing a service token.
func (self *Sidecar) harnessInstructionsWriteGuard(ctx context.Context, cancel context.CancelFunc, owner *harnessInstructionsOwner, vaultId Id) *evsFileWriteGuard {
	identity := owner.scope.identity
	pin := owner.scope.state.Pin()
	return &evsFileWriteGuard{
		sign: func(plan *EvsPushPlan, sign func() (*bridge.Signed, error)) (*bridge.Signed, error) {
			if plan.RepoId != vaultId || plan.SignerSidecarId != identity.SidecarId ||
				plan.ClientId != identity.ClientId || !proto.Equal(plan.Auth, pin) {
				return nil, fmt.Errorf("%w: the network's config moved on before the write was signed", ErrHarnessConfigUnavailable)
			}
			var signed *bridge.Signed
			err := self.withHarnessInstructionsBinding(ctx, owner, func() error {
				var err error
				signed, err = sign()
				return err
			})
			return signed, err
		},
		beforeSend: func(statement *EvsStatement) error {
			push := statement.Push
			if !bytes.Equal(push.GetRepoId(), vaultId.Bytes()) || !bytes.Equal(push.GetSignerSidecarId(), identity.SidecarId.Bytes()) ||
				!bytes.Equal(push.GetClientId(), identity.ClientId.Bytes()) || !proto.Equal(push.GetAuth(), pin) ||
				statement.Verify(identity.IdentityPublicKey) != nil {
				cancel()
				return fmt.Errorf("%w: the push is not the one this device signed for the write", ErrHarnessConfigUnavailable)
			}
			if err := self.withHarnessInstructionsBinding(ctx, owner, nil); err != nil {
				cancel()
				return err
			}
			owner.scope.noteSent()
			return nil
		},
		refused: owner.scope.noteRefused,
	}
}

// Compares the instructions on every retry. A write to some other config key
// can land while the editor is open and will survive the instruction edit.
func harnessInstructionsChange(maxByteCount int, vaultId Id, before, text string) (MemberHarnessConfigChange, error) {
	if err := checkHarnessInstructionsText(text, maxByteCount); err != nil {
		return nil, err
	}
	var value json.RawMessage
	if text != "" {
		encoded, err := json.Marshal(text)
		if err != nil {
			return nil, err
		}
		value = encoded
	}
	return func(config *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		if config.VaultId != vaultId {
			return nil, ErrHarnessInstructionsChanged
		}
		current, err := harnessInstructionsText(config, maxByteCount)
		if err != nil {
			return nil, err
		}
		if current != before {
			return nil, ErrHarnessInstructionsChanged
		}
		if current == text {
			return nil, nil
		}
		return []*MemberHarnessConfigEdit{{Path: []string{harnessInstructionsKey}, Value: value}}, nil
	}, nil
}

// Store the edit time alongside the actual change. Edits of unrelated
// settings and an unchanged save leave the displayed date intact.
func harnessInstructionsAt(change MemberHarnessConfigChange, when time.Time) MemberHarnessConfigChange {
	return func(config *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		edits, err := change(config)
		if err != nil || len(edits) == 0 {
			return edits, err
		}
		stamp, err := json.Marshal(when.UTC())
		if err != nil {
			return nil, err
		}
		return append(edits, &MemberHarnessConfigEdit{Path: []string{harnessInstructionsChangedKey}, Value: stamp}), nil
	}
}
