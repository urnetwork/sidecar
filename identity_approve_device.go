//go:build !sidecar_http && !ios_extension

// A member's device admits another one of the member's devices by its sidecar id, after the person compares the safety
// number both show (§5.6's genesis and safety rows; §7.9's join and retire rows): `ur approve device <sidecar_id>`.
// It reads the log to its tip first, so a laptop that comes back after weeks admits nobody by the log as it was.
//
// It is how the store's device lets in one that found the network store by the listeners list (storage_join.go), a
// device paired with it included, whose full admission replaces its reach-only one, and how a hosted network's device
// lets in a new one that holds no invite, auth key or recovery code. Api names the target's binding and whether its
// client is tagged, which can only narrow the act: the key admitted is the one the person's comparison covers.

package sidecar

import (
	"bytes"
	"context"
	"errors"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Why a device admission was refused before anything was signed.
var (
	// The number, network or member confirmed is not the one this device shows now.
	ErrDeviceAdmissionConfirmation = errors.New("compare the device's safety number again: what was confirmed is not what this device shows now")
	// The target's api identity is not an active untagged device of this network.
	ErrDeviceAdmissionTarget = errors.New("that sidecar is not an active untagged device of this network")
	// The verified log already admits the target fully.
	ErrDeviceAdmissionStands = errors.New("that device is admitted already")
	// An island admits its own device's agents and tagged sidecars, and another member device only by a pairing.
	ErrDeviceAdmissionIsland = errors.New("this device keeps its own storage, which admits no other device: pair them with `ur pair add`, or make a daemon the network's store with `ur indexer add --store` first")
)

// What the admitting device shows for the person to compare, and the admission it stands for.
type DeviceAdmissionPreview struct {
	// 60 digits over this network's Genesis and the target's identity key (FormatSafetyNumber).
	SafetyNumber string `json:"safety_number"`
	NetworkId    Id     `json:"network_id"`
	MemberId     Id     `json:"member_id"`
}

// memberDeviceAdmissionRequest of this device's own member's device target.
func (self *Sidecar) deviceAdmissionRequest(ctx context.Context, target Id) (*SidecarAdmissionRequest, *DeviceAdmissionPreview, error) {
	authority := self.authority()
	if authority == nil || authority.Pin() == nil {
		return nil, nil, ErrSidecarActNoAuthority
	}
	if identity := self.currentIdentity(); identity != nil && target == identity.SidecarId {
		return nil, nil, ErrDeviceAdmissionTarget
	}
	// a device that was away may be held or removed by now, which it learns from the log before it signs into it; where
	// the log is out of reach the statement finds that out itself
	if catchUp, ok := authority.(SidecarAuthorityCatchUp); ok {
		if err := catchUp.CatchUp(ctx); err != nil && self.log.V(1).Enabled() {
			self.log.Infof("[identity]the log was not read before a device's admission: %s", err)
		}
	}
	own, ok := self.approvalCapableAdmission(authority)
	if !ok {
		return nil, nil, ErrSidecarApprovalAuthority
	}
	return self.memberDeviceAdmissionRequest(ctx, target, own.MemberId)
}

// Reads target's current binding and checks that this device may admit it as memberId's, signing nothing.
func (self *Sidecar) memberDeviceAdmissionRequest(ctx context.Context, target Id, memberId Id) (*SidecarAdmissionRequest, *DeviceAdmissionPreview, error) {
	identity, authority := self.currentIdentity(), self.authority()
	if identity == nil || authority == nil || authority.Pin() == nil {
		return nil, nil, ErrSidecarActNoAuthority
	}
	if target == (Id{}) || target == identity.SidecarId {
		return nil, nil, ErrDeviceAdmissionTarget
	}
	admits := self.admitsFor(authority, target, memberId, nil)
	if !admits && !self.admitsInvitee(authority, memberId) {
		return nil, nil, self.admissionRefusal(authority, memberId)
	}
	if self.StorageMode() == StorageModeIsland {
		return nil, nil, ErrDeviceAdmissionIsland
	}
	record, err := self.sidecarApi.GetIdentity(ctx, target, 0)
	if err != nil {
		return nil, nil, err
	}
	binding, err := VerifySidecarIdentityBinding(record.Binding)
	if err != nil || binding.NetworkId != identity.NetworkId || binding.SidecarId != target ||
		!bytes.Equal(record.IdentityPublicKey, binding.IdentityPublicKey) {
		return nil, nil, ErrSidecarApiReply
	}
	// the lookup by client carries the tagged mark, which the one by sidecar leaves out
	client, err := self.storagePairingIdentity(ctx, binding.ClientId)
	if err != nil {
		return nil, nil, err
	}
	if *client.Tagged || *client.SidecarId != target || client.Status != "active" ||
		client.IdentityAlg != configIdentityAlgDouble || !bytes.Equal(client.IdentityPublicKey, binding.IdentityPublicKey) {
		return nil, nil, ErrDeviceAdmissionTarget
	}
	if admitted := authority.Admission(target); admitted != nil {
		switch {
		case admitted.Row == nil || admitted.Row.GetRevokedAt() != 0 || admitted.MemberId != memberId ||
			!bytes.Equal(admitted.IdentityKey, binding.IdentityPublicKey):
			// a sidecar id is admitted once: a revoked device enrolls again under a new one
			return nil, nil, ErrDeviceAdmissionTarget
		case !configRowPaired(admitted.Row):
			return nil, nil, ErrDeviceAdmissionStands
		}
	}
	anchor, err := self.LogAnchor()
	if err != nil {
		return nil, nil, err
	}
	number, err := SafetyNumber(anchor.GenesisSha256, bridge.SigningKeyHash(binding.IdentityPublicKey))
	if err != nil {
		return nil, nil, err
	}
	request := &SidecarAdmissionRequest{SidecarId: target, MemberId: memberId, IdentityPublicKey: binding.IdentityPublicKey}
	role, invited, err := self.verifiesInviteJoin(authority, record.InviteJoin, binding, memberId)
	if err != nil {
		return nil, nil, err
	}
	if invited {
		request.inviteId = &record.InviteJoin.InviteId
		request.Capabilities = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED)
		if _, known := sidecarMemberRole(authority, memberId); !known {
			request.joinsAs = memberInviteSignedRole(role)
		}
	} else if !admits {
		return nil, nil, self.admissionRefusal(authority, memberId)
	}
	return request,
		&DeviceAdmissionPreview{SafetyNumber: number, NetworkId: identity.NetworkId, MemberId: memberId}, nil
}

// The safety number to compare before admitting target as another of this device's member's devices. Signs nothing.
func (self *Sidecar) PreviewDeviceAdmission(ctx context.Context, target Id) (*DeviceAdmissionPreview, error) {
	_, preview, err := self.deviceAdmissionRequest(ctx, target)
	return preview, err
}

// Admits target once the person confirmed preview on a terminal or in an app: every check runs again, so a key, network
// or member that changed since the comparison signs nothing.
func (self *Sidecar) ConfirmDeviceAdmission(ctx context.Context, target Id, preview DeviceAdmissionPreview, check SidecarPresenceCheck) error {
	request, current, err := self.deviceAdmissionRequest(ctx, target)
	if err != nil {
		return err
	}
	if *current != preview {
		return ErrDeviceAdmissionConfirmation
	}
	item, err := self.OpenAdmission(request)
	if err != nil {
		return err
	}
	if err := self.reopenAnsweredAdmission(item, target); err != nil {
		return err
	}
	return self.DecideApproval(ctx, item, SidecarDecisionApprove, SidecarActConfirmed, check)
}
