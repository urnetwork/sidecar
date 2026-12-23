//go:build !ios_extension && !sidecar_http

// A preview stays in memory on its originating control only (QD-2100).
package sidecar

import (
	"bytes"
	"context"
)

// The approval is for one key on one committed enrollment and policy
// head. Reinstalling the same authority invalidates a pending review.
type sshKeyReview struct {
	control   context.Context
	id        Id
	authority *ConfigAuthority
	epoch     uint64
	signer    *sshDeviceSigner
	state     *ConfigState
}

// Neither a caller-supplied fingerprint nor an identity string is proof.
func (self *sshKeyReview) matches(signer *sshDeviceSigner, authority *ConfigAuthority, state *ConfigState) bool {
	if self == nil || self.control == nil || self.control.Err() != nil || signer == nil || self.signer == nil || self.authority != authority || authority == nil ||
		self.state != state || state == nil || self.signer.keys != signer.keys || !self.signer.owner.matches(signer.owner) || !bytes.Equal(self.signer.public, signer.public) {
		return false
	}
	core := signer.keys.sidecar
	core.authorities.stateLock.Lock()
	defer core.authorities.stateLock.Unlock()
	return core.authorities.authority == authority && core.authorities.changes == self.epoch
}

// Only an already admitted, consented member device can opt in. This
// creates at most a local sealed key and never files an action.
func (self *SshKeys) reviewKey(ctx context.Context, control context.Context) (*sshKeyReview, error) {
	if self == nil || control == nil || control.Err() != nil || ctx.Err() != nil {
		return nil, ErrSshDeviceKeyRefused
	}
	core := self.sidecar
	core.authorities.stateLock.Lock()
	authority, _ := core.authorities.authority.(*ConfigAuthority)
	epoch := core.authorities.changes
	core.authorities.stateLock.Unlock()
	if authority == nil || authority.client == nil {
		return nil, sshKeyRefused("this device follows no configuration")
	}
	owner, _, err := self.owner()
	if err != nil {
		return nil, err
	}
	state, row, err := self.registrationState(authority, owner)
	if err != nil {
		return nil, err
	}
	if !configRowMemberDevice(row) {
		return nil, sshKeyRefused("this device is no member's own device")
	}
	member, ok := configRowMember(row)
	acl, err := state.Acl()
	if err != nil || !ok || !acl.ConsentedFor(owner.identity.SidecarId, member) {
		return nil, sshKeyRefused("this device's member has not consented to it")
	}
	signer, err := self.signer()
	if err != nil {
		return nil, err
	}
	review := &sshKeyReview{control: control, id: NewId(), authority: authority, epoch: epoch, signer: signer, state: state}
	current, _, err := self.registrationState(authority, owner)
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil || !owner.matches(signer.owner) || !review.matches(signer, authority, current) {
		return nil, sshKeyRefused("the configuration moved during the review")
	}
	return review, nil
}
