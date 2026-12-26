//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// QD-2061. Cloud sign-in is a hint beside the open-access item in a preview. It never enters a statement, acts
// as a credential or launches a browser. A refusal is private to this live installation.
package sidecar

import (
	"context"
	"crypto/sha256"
)

// A sign-in offer for the exact authority and inventory that refused the credential.
type cloudCredentialRefusal struct {
	digest           [sha256.Size]byte
	authorityVersion uint64
	effectsVersion   uint64
}

// A successful sign-in clears all refusals under the previous credential inventory, even for unchanged identifiers.
func (self *CloudWizard) clearCloudRefusals() {
	sidecar := self.args.Sidecar
	if sidecar == nil {
		return
	}
	effects, _, _ := sidecar.cloudRevokeEffects(sidecar.cloudRevokeEnrollment())
	host, ok := effects.(*cloudRevokeHost)
	if !ok {
		return
	}
	host.stateLock.Lock()
	defer host.stateLock.Unlock()
	host.signIns++
	host.refusals = nil
}

// A refusal never authorizes an act. A stale or unreadable snapshot cannot offer sign-in.
func (self *cloudRevokeHost) cloudSignInNeeded(ctx context.Context, cloud deviceCloudRevoke) bool {
	attempt := cloud.attempt()
	ctx = context.WithValue(ctx, cloudRevokeScopeKey{}, cloud)
	inventory, digest, err := self.inventory(ctx, attempt)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	refusal, found := self.refusals[attempt]
	if err != nil || ctx.Err() != nil || self.signIns != inventory.signIns {
		delete(self.refusals, attempt)
		return false
	}
	if !found || refusal.digest != digest || refusal.authorityVersion != cloud.scope.authorityVersion || refusal.effectsVersion != cloud.scope.effectsVersion {
		delete(self.refusals, attempt)
		return inventory.missing
	}
	return true
}

// Only a refused provider call on a still-current credential selection warrants a later sign-in hint.
func (self *cloudRevokeHost) rememberRefusal(inventory *cloudRemovalInventory, digest [sha256.Size]byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.signIns != inventory.signIns {
		return
	}
	if self.refusals == nil {
		self.refusals = map[CloudRevokeAttempt]cloudCredentialRefusal{}
	}
	self.refusals[inventory.Attempt] = cloudCredentialRefusal{digest: digest, authorityVersion: inventory.scope.authorityVersion, effectsVersion: inventory.scope.effectsVersion}
}

// The in-memory renewal count. A renewed sign-in invalidates outstanding provider responses.
func (self *cloudRevokeHost) signInCount() uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.signIns
}
