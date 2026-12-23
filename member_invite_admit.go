//go:build !sidecar_http && !ios_extension

// The inviting device lets in an invitee's first device: member_invite_join.go's admit step, on the legs that open an
// item for a waiting device (identity_waiting_devices.go).

package sidecar

import (
	"bytes"
	"context"
	"errors"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Admits request's device by the invite its MAC verified under when its item opened: the member first, where the log
// holds none, then the device with SIDECAR_CAPABILITY_INVITED. Everything the item was opened on is read again: api no
// longer names the device of a person it removed as active, and the log holds no removal of one it never admitted. An
// invite used since admits nothing more by itself, so the device goes in, if this device may let it, without the
// capability.
func (self *Sidecar) admitInvitedDevice(ctx context.Context, request *SidecarAdmissionRequest, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	current, _, err := self.memberDeviceAdmissionRequest(ctx, request.SidecarId, request.MemberId)
	if err != nil {
		return err
	}
	if !bytes.Equal(current.IdentityPublicKey, request.IdentityPublicKey) || current.joinsAs != 0 && current.joinsAs != request.joinsAs {
		return ErrDeviceAdmissionConfirmation
	}
	identity, secrets := self.currentIdentity(), self.currentCoreSecrets()
	if identity == nil || secrets == nil {
		return ErrSidecarNoIdentity
	}
	var kept *keptMemberInvite
	if current.inviteId != nil {
		if kept, err = self.keptMemberInvite(*current.inviteId); err != nil {
			return err
		}
		if kept == nil {
			// another approval used it between the two reads
			return ErrDeviceAdmissionConfirmation
		}
		defer kept.erase()
	}
	act, err := self.newAct(origin)
	if err != nil {
		return err
	}
	if current.joinsAs != 0 {
		if err := act.Add(bridge.SignedType_SIGNED_MEMBER_ADMIT, &protocol.MemberAdmit{
			MemberId: request.MemberId.Bytes(),
			Role:     current.joinsAs,
		}); err != nil {
			return err
		}
	}
	if err := act.Add(bridge.SignedType_SIGNED_SIDECAR_ADMIT, &protocol.SidecarAdmit{
		NetworkId:         identity.NetworkId.Bytes(),
		SidecarId:         request.SidecarId.Bytes(),
		IdentityPublicKey: current.IdentityPublicKey,
		IdentityAlg:       configIdentityAlgDouble,
		MemberId:          request.MemberId.Bytes(),
		Capabilities:      current.Capabilities,
	}); err != nil {
		return err
	}
	if kept == nil {
		_, err := act.Run(ctx, check)
		return err
	}
	// the invite is this device's alone before a signature leaves, so no lost answer or crash lets another one use it
	kept.admitting = request.SidecarId
	if err := kept.put(secrets); err != nil {
		return err
	}
	if _, err := act.Run(ctx, check); err != nil {
		if errors.Is(err, ErrSidecarActPresence) {
			// nothing was signed
			kept.admitting = Id{}
			return errors.Join(err, kept.put(secrets))
		}
		// signed: dropUsedMemberInvites erases the secret once the log shows the device
		return err
	}
	if err := secrets.Delete(memberInviteRecordName(kept.inviteId)); err != nil {
		// the device is in, and the next look erases what is kept (dropUsedMemberInvites)
		self.log.Warningf("[identity]a used invite's join secret is still kept: %s", err)
	}
	return nil
}

// Erases the join secret of each invite whose device the log admits: one whose admission landed after its answer was
// lost, or after a crash. The device's own approval erases the rest.
func (self *Sidecar) dropUsedMemberInvites() error {
	authority, secrets := self.authority(), self.currentCoreSecrets()
	if authority == nil || secrets == nil {
		return nil
	}
	names, err := secrets.List(sidecarMemberInvitePrefix)
	if err != nil {
		return err
	}
	for _, name := range names {
		kept, err := readKeptMemberInvite(secrets, name)
		if errors.Is(err, ErrSidecarStoreAbsent) {
			continue
		}
		if err != nil {
			return err
		}
		kept.erase()
		if kept.admitting != (Id{}) && authority.Admission(kept.admitting) != nil {
			if err := secrets.Delete(name); err != nil {
				return err
			}
		}
	}
	return nil
}
