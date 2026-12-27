//go:build !ios_extension && !sidecar_http

package sidecar

// identity_team_deletion.go -- the deletion of a whole Team from a browser (DESIGN §7.9; owner decision 1316).
//
// The server deletes the Team by the Owner's own sign-in, which this device holds nothing of, so nothing is signed here.
// What this device adds is what the server's page can't: the role as the network's log signs it, and the person's
// presence key over the network, its name and the person. An app and ur ask nothing here: the name typed there and their
// own confirmation stand before the request.
//
// The key's yes reaches no server. It keeps somebody else at an open browser from deleting the Team, and no page that
// was made to lie: that one holds the sign-in itself.

import (
	"context"
	"encoding/binary"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Whether this device's person is memberId and an Owner of the network networkId, as the newest verified state signs
// it: who may delete the Team.
func (self *Sidecar) OwnsTeam(networkId Id, memberId Id) bool {
	identity := self.Identity()
	own, held := self.OwnMemberId()
	if identity == nil || identity.NetworkId != networkId || !held || own != memberId {
		return false
	}
	state, err := self.configState()
	return err == nil && state.Member(memberId).GetRole() == bridge.MemberRole_MEMBER_ROLE_OWNER
}

// Has the person confirm that the Team networkId, which they know as networkName, is deleted. It deletes nothing.
// ErrSidecarApprovalAuthority for anybody but an Owner, ErrSidecarActPresence for every answer but their yes.
func (self *Sidecar) ConfirmTeamDeletion(ctx context.Context, networkId Id, networkName string, memberId Id) error {
	if !self.OwnsTeam(networkId, memberId) {
		return ErrSidecarApprovalAuthority
	}
	content := binary.BigEndian.AppendUint32(append(networkId.Bytes(), memberId.Bytes()...), uint32(len(networkName)))
	gate, err := self.openHarnessSave(&harnessSaving{save: HarnessSaveTeamDelete, content: append(content, networkName...),
		facts: harnessSaveFact(func(facts *harnessSaveFacts) {
			self.networkFact(facts.part(HarnessSaveWordTeamDeleted, "the Team is deleted for everybody in it"))
		})})
	if err != nil {
		return err
	}
	if gate.waits(nil) {
		if err := gate.confirm(ctx, Id{}); err != nil {
			return err
		}
	}
	// their role can move while they are asked
	if !self.OwnsTeam(networkId, memberId) {
		return ErrSidecarApprovalAuthority
	}
	return nil
}
