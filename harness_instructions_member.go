//go:build !ios_extension && !sidecar_http && !js

// Native access to the member's standing instructions. Each operation uses a
// single active member replica, identity, verified config pin and vault.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Pins a native read to the device's verified replica and committed enrollment.
func (self *Sidecar) harnessInstructionsReadBinding(ctx context.Context) (*harnessInstructionsReadBinding, error) {
	scope, err := self.safetyApprovalScope()
	if err != nil {
		return nil, err
	}
	readCtx, cancel := self.harnessInstructionsContext(ctx, scope.replica, scope.instanceChanged, scope.followerChanged)
	return &harnessInstructionsReadBinding{
		ctx: readCtx, cancel: cancel, sidecarId: scope.identity.SidecarId, state: scope.state, evs: scope.evs,
		check: func(checkRights func() error) error {
			return self.withSafetyApprovalWriteBinding(readCtx, scope, self.checkSafetyApprovalScope, nil, checkRights)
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
	scope, err := self.safetyApprovalScope()
	if err != nil {
		return err
	}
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
	if !scope.owns(place) {
		return ErrHarnessConfigUnavailable
	}
	if !place.authority.ApprovalCapable(place.sidecarId) {
		return fmt.Errorf("%w: this device is not approval-capable", ErrHarnessConfigRefused)
	}
	if place.vaultId != vaultId {
		return ErrHarnessInstructionsChanged
	}
	writeCtx, cancel := self.harnessInstructionsContext(ctx, scope.replica, scope.instanceChanged, scope.followerChanged)
	defer cancel()
	check := func() error {
		return self.withSafetyApprovalWriteBinding(writeCtx, scope, self.checkSafetyApprovalScope, nil, nil)
	}
	if err := check(); err != nil {
		return err
	}
	guard := self.harnessInstructionsWriteGuard(writeCtx, cancel, scope, vaultId)
	_, err = store.updateAt(writeCtx, place, func(config *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		if err := check(); err != nil {
			return nil, err
		}
		return change(config)
	}, guard)
	return err
}

// Checks the authorized vault, signer and pin at signing and again before each
// network submission, including after obtaining or renewing a service token.
func (self *Sidecar) harnessInstructionsWriteGuard(ctx context.Context, cancel context.CancelFunc, scope safetyApprovalScope, vaultId Id) *evsFileWriteGuard {
	identity := scope.identity
	pin := scope.state.Pin()
	return &evsFileWriteGuard{
		sign: func(plan *EvsPushPlan, sign func() (*bridge.Signed, error)) (*bridge.Signed, error) {
			if plan.RepoId != vaultId || plan.SignerSidecarId != identity.SidecarId ||
				plan.ClientId != identity.ClientId || !proto.Equal(plan.Auth, pin) {
				return nil, ErrHarnessConfigUnavailable
			}
			var signed *bridge.Signed
			err := self.withSafetyApprovalWriteBinding(ctx, scope, self.checkSafetyApprovalScope, nil, func() error {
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
				return ErrHarnessConfigUnavailable
			}
			if err := self.withSafetyApprovalWriteBinding(ctx, scope, self.checkSafetyApprovalScope, nil, nil); err != nil {
				cancel()
				return err
			}
			return nil
		},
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
