//go:build !ios_extension && !sidecar_http

// A preview stays in memory on its originating control only (QD-2100).
package sidecar

import (
	"bytes"
	"context"
)

// The approval is for one key on one committed enrollment, as its member's
// own consented device. The network's log may go on before the person
// answers. Nothing they were shown is in it, so its newest state is asked
// for the device's standing, and is no part of the review. A log that is
// started again ends the review, and so does reinstalling the same authority.
type sshKeyReview struct {
	control   context.Context
	id        Id
	authority *ConfigAuthority
	epoch     uint64
	signer    *sshDeviceSigner
	log       *ConfigLog
	member    Id
}

// Neither a caller-supplied fingerprint nor an identity string is proof.
// The caller has checked that the device's admission stands under state.
func (self *sshKeyReview) matches(signer *sshDeviceSigner, authority *ConfigAuthority, state *ConfigState) bool {
	if self == nil || self.control == nil || self.control.Err() != nil || signer == nil || self.signer == nil || self.authority != authority || authority == nil ||
		state == nil || self.log == nil || authority.client.Log() != self.log ||
		self.signer.keys != signer.keys || !self.signer.owner.matches(signer.owner) || !bytes.Equal(self.signer.public, signer.public) {
		return false
	}
	if member, err := sshKeyReviewMember(state, signer.owner.identity.SidecarId); err != nil || member != self.member {
		return false
	}
	core := signer.keys.sidecar
	core.authorities.stateLock.Lock()
	defer core.authorities.stateLock.Unlock()
	return core.authorities.authority == authority && core.authorities.changes == self.epoch
}

// The member whose own device this is under state, once they consented to it.
func sshKeyReviewMember(state *ConfigState, sidecarId Id) (Id, error) {
	row := state.SidecarRow(sidecarId)
	if !configRowMemberDevice(row) {
		return Id{}, sshKeyRefused("this device is no member's own device")
	}
	member, ok := configRowMember(row)
	acl, err := state.Acl()
	if err != nil || !ok || !acl.ConsentedFor(sidecarId, member) {
		return Id{}, sshKeyRefused("this device's member has not consented to it")
	}
	return member, nil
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
	log := authority.client.Log()
	state, _, err := self.registrationState(authority, owner)
	if err != nil {
		return nil, err
	}
	member, err := sshKeyReviewMember(state, owner.identity.SidecarId)
	if err != nil {
		return nil, err
	}
	signer, err := self.signer()
	if err != nil {
		return nil, err
	}
	review := &sshKeyReview{control: control, id: NewId(), authority: authority, epoch: epoch, signer: signer, log: log, member: member}
	current, _, err := self.registrationState(authority, owner)
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil || !owner.matches(signer.owner) || !review.matches(signer, authority, current) {
		return nil, sshKeyRefused("the configuration moved during the review")
	}
	return review, nil
}
