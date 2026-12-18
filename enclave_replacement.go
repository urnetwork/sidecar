//go:build !ios_extension && !sidecar_http

// Planned replacement under sections 11.10–11 and QD-2132. The host that
// reserves and spends the effect is installed independently. A loss
// or a balance restart cannot stand in for the live profile.
package sidecar

import (
	"context"
	"crypto/sha256"
)

// The exact placement and verified settings the current keeper saw.
// No part of the selection authorizes a change of price, machine,
// sponsor, reservation or role.
type EnclaveProfileReplacement struct {
	Target          EnclaveLifecycleTarget
	Keeper          Id
	Member          Id
	Vault           Id
	Writer          Id
	Version         uint64
	BootstrapSha256 [sha256.Size]byte
	ExpiresMs       int64
	Provider        string
	Label           string
	Shape           string
	Role            string
	Egress          string
	HourNanoUsd     uint64
	MakeBeforeBreak bool
}

// Only a verified, live plan reaches a replacement host. This local
// context value binds its dispatch and is never an approval.
type enclaveReplacementKey struct{}

// Re-read the live card after the independent host's authorization.
// Any uncertainty leaves the old room alone, without a retry or a
// conversion to a bare keeper start.
func (self *EnclaveKeeper) replaceProfile(ctx context.Context, plan EnclaveProfileReplacement) error {
	if self.AuthorizeReplacement == nil || self.StartNext == nil || plan.Keeper == (Id{}) || plan.Member == (Id{}) ||
		plan.Vault == (Id{}) || plan.Target.SidecarId == (Id{}) || plan.Target.Incarnation == ^uint64(0) ||
		plan.ExpiresMs <= self.Clock.Now().UnixMilli() || !enclaveHousekeepCurrent(ctx) {
		return ErrSidecarGateDenied
	}
	if !enclaveHousekeepClaim(ctx, plan.Target, false) {
		return ErrEnclaveLaunchPending
	}
	if err := self.AuthorizeReplacement(ctx, plan); err != nil {
		return err
	}
	current, err := self.Card(ctx, plan.Target.EnclaveId)
	if err != nil {
		return err
	}
	if !current.Replace || current.replacement != plan || !enclaveHousekeepCurrent(ctx) {
		return ErrEnclaveSettingsConflict
	}
	return self.StartNext(context.WithValue(ctx, enclaveReplacementKey{}, plan), plan.Target, plan.MakeBeforeBreak)
}
