//go:build !ios_extension && !sidecar_http

// Installing the broker client must preserve the owner's separately
// installed cloud and profile controls. Route each operation from the
// currently signed target. No failed attempt tries a second provider.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"

	"github.com/urnetwork/sidecar/protocol"
)

// The same operator, enclave and incarnation must agree across the
// bootstrap, its newest signed settings and the addressed control.
func (self *EnclaveProvisioner) controlProvider(ctx context.Context, target EnclaveLifecycleTarget) (string, error) {
	if self.store == nil || target.EnclaveId == (Id{}) || target.SidecarId == (Id{}) || target.Incarnation == 0 || ctx.Err() != nil {
		return "", ErrSidecarGateDenied
	}
	read, err := self.store.Read(ctx, target.EnclaveId)
	if err != nil {
		return "", err
	}
	current, b, err := enclaveRemovalSubject(read.File, self.store.settings)
	if standing, bootstrap, standingErr := enclaveStandingTarget(read.File, self.store.settings); standingErr == nil && target == standing {
		// after a start that was never admitted a removal names that one, and the next start the one before it
		current, b, err = standing, bootstrap, nil
	}
	if err != nil || target != current || read.Version == 0 || len(read.PassedOver) != 0 || read.WriterSidecarId == (Id{}) {
		return "", ErrEnclaveSettingsConflict
	}
	provider := read.File.Provider
	if provider == EnclaveProviderCathedral && b.GetCloud() == "" && read.File.Label == "" ||
		EnclaveCloudKnown(provider) && b.GetCloud() == provider && read.File.Label != "" {
		return provider, ctx.Err()
	}
	return "", ErrEnclaveSettingsConflict
}

// Refuses a person's bare start of the network's mail indexer: the server gives its key only behind an approval, or to its
// keeper after a loss (§11.10), so it starts again through a review and its approval (EnclaveLaunchSpec.StartId).
func (self *EnclaveProvisioner) startNeedsApproval(ctx context.Context, target EnclaveLifecycleTarget) error {
	read, err := self.store.Read(ctx, target.EnclaveId)
	if err != nil {
		return err
	}
	if read.File == nil || read.File.Role == "indexer" {
		return ErrSidecarGateDenied
	}
	return nil
}

// Keep a private copy of the installed controls. An absent own-cloud
// operation stays unavailable even where the broker supports its peer.
func (self *EnclaveProvisioner) bindLifecycle() {
	lifecycle := self.lifecycle
	prior := *lifecycle
	keeper := *prior.Keeper
	keeper.recordLoss = prior.RecordStop
	if self.stops != nil {
		self.stops.Explain(&keeper)
	}
	next := keeper.StartNext
	lifecycle.Keeper = &keeper
	self.revoke = prior.Revoke
	if prior.sweep != nil {
		self.revoke = prior.sweep
	}
	lifecycle.finish, lifecycle.revokeEnded, lifecycle.revokeRemoved = self.finish, self.revokeEnded, self.revokeRemoved
	if self.recorder != nil {
		lifecycle.recordRemoval = self.recordRemoval
	}
	keeper.StartNext = func(ctx context.Context, target EnclaveLifecycleTarget, makeBeforeBreak bool) error {
		provider, err := self.controlProvider(ctx, target)
		if err != nil {
			return &enclaveStartUnaskedError{cause: err}
		}
		card, err := keeper.Card(ctx, target.EnclaveId)
		if err != nil {
			return &enclaveStartUnaskedError{cause: err}
		}
		if card.Target != target || card.MakeBeforeBreak != makeBeforeBreak || !enclaveHousekeepCurrent(ctx) {
			return &enclaveStartUnaskedError{cause: ErrEnclaveSettingsConflict}
		}
		plan, replacing := ctx.Value(enclaveReplacementKey{}).(EnclaveProfileReplacement)
		if replacing || card.Replace || makeBeforeBreak {
			if !replacing || !card.Replace || next == nil || card.replacement != plan ||
				plan.Provider != provider || plan.ExpiresMs <= keeper.Clock.Now().UnixMilli() {
				return ErrSidecarGateDenied
			}
			return next(ctx, target, makeBeforeBreak)
		}
		if !card.Restart {
			return &enclaveStartUnaskedError{cause: ErrSidecarGateDenied}
		}
		if provider != EnclaveProviderCathedral {
			if next == nil {
				return &enclaveStartUnaskedError{cause: ErrEnclaveNoProvider}
			}
			return next(ctx, target, false)
		}
		_, err = self.restart(ctx, target, EnclaveStartKeeper)
		return err
	}
	if next == nil {
		keeper.AuthorizeReplacement = nil
	}
	lifecycle.RequestStart = func(ctx context.Context, target EnclaveLifecycleTarget) (EnclaveLifecycleTarget, error) {
		provider, err := self.controlProvider(ctx, target)
		if err != nil {
			return EnclaveLifecycleTarget{}, err
		}
		if provider != EnclaveProviderCathedral {
			if prior.RequestStart == nil {
				return EnclaveLifecycleTarget{}, ErrEnclaveNoProvider
			}
			return prior.RequestStart(ctx, target)
		}
		if err := self.startNeedsApproval(ctx, target); err != nil {
			return EnclaveLifecycleTarget{}, err
		}
		return self.restart(ctx, target, EnclaveStartPerson)
	}
	if prior.RecordStop != nil {
		lifecycle.RecordStop = func(ctx context.Context, target EnclaveLifecycleTarget, reason EnclaveStopRecord) error {
			provider, err := self.controlProvider(ctx, target)
			if err != nil {
				return err
			}
			if provider != EnclaveProviderCathedral && prior.RequestStop == nil {
				return ErrEnclaveNoProvider
			}
			return prior.RecordStop(ctx, target, reason)
		}
	}
	lifecycle.RequestStop = func(ctx context.Context, target EnclaveLifecycleTarget) error {
		provider, err := self.controlProvider(ctx, target)
		if err != nil {
			return err
		}
		if provider != EnclaveProviderCathedral {
			if prior.RequestStop == nil {
				return ErrEnclaveNoProvider
			}
			return prior.RequestStop(ctx, target)
		}
		view, err := self.client.endRoom(ctx, target.EnclaveId, target.Incarnation, false)
		if err != nil {
			return err
		}
		if view.State != protocol.EnclaveState_ENCLAVE_STATE_STOPPED && view.State != protocol.EnclaveState_ENCLAVE_STATE_STOPPING {
			return ErrEnclaveLaunchChanged
		}
		return nil
	}
	if host, ok := enclaveProvisionSourceAs[enclavePredecessorHost](self.EnclaveProvisionSource); ok {
		lifecycle.settleStopped = func(ctx context.Context, target EnclaveLifecycleTarget) {
			// The room is stopped whatever becomes of this. A revocation that can't be signed now is signed by the next
			// start or a keeper's pass, and until then the incarnation can do nothing: its machine is gone.
			if err := host.settlePredecessor(ctx, target); err != nil {
				self.device.log.Infof("[enclave]the stopped incarnation keeps its admission for now: %s\n", err)
			}
		}
	}
	if prior.Revoke != nil {
		lifecycle.Revoke = func(ctx context.Context, target EnclaveLifecycleTarget, key []byte) error {
			provider, err := self.controlProvider(ctx, target)
			if err != nil {
				return err
			}
			if provider != EnclaveProviderCathedral && prior.Destroy == nil {
				return ErrEnclaveNoProvider
			}
			return prior.Revoke(ctx, target, key)
		}
	}
	lifecycle.Destroy = func(ctx context.Context, target EnclaveLifecycleTarget, key []byte) error {
		if len(key) != sha256.Size {
			return ErrSidecarGateDenied
		}
		provider, err := self.controlProvider(ctx, target)
		if err != nil {
			return err
		}
		if provider != EnclaveProviderCathedral {
			if prior.Destroy == nil {
				return ErrEnclaveNoProvider
			}
			return prior.Destroy(ctx, target, key)
		}
		return self.deleteRoom(ctx, target)
	}
}

// Deletes the enclave at the broker, which does so by its newest room. That one is not target's where a launch was cut
// off: a later room was made whose number was never saved, or the start that was saved before the broker was asked never
// reached it, and the room before it still stands. Neither is deleted while it has not ended.
func (self *EnclaveProvisioner) deleteRoom(ctx context.Context, target EnclaveLifecycleTarget) error {
	_, err := self.client.endRoom(ctx, target.EnclaveId, target.Incarnation, true)
	if err == nil {
		return nil
	}
	view, viewErr := self.client.Get(ctx, target.EnclaveId)
	if viewErr != nil || view.Incarnation == target.Incarnation || view.State != protocol.EnclaveState_ENCLAVE_STATE_STOPPED &&
		view.State != protocol.EnclaveState_ENCLAVE_STATE_FAILED {
		return err
	}
	if view.Incarnation < target.Incarnation {
		read, err := self.store.Read(ctx, target.EnclaveId)
		if err != nil {
			return err
		}
		if !enclaveUnfinished(read.File) {
			return ErrEnclaveSettingsConflict
		}
		earlier := read.File.Incarnation(view.Incarnation)
		if earlier == nil {
			return ErrEnclaveSettingsConflict
		}
		if hash := EnclaveBootstrapSha256(earlier.Bootstrap); !bytes.Equal(view.BootstrapSha256, hash[:]) {
			return ErrEnclaveSettingsConflict
		}
	}
	_, err = self.client.endRoom(ctx, target.EnclaveId, view.Incarnation, true)
	return err
}
