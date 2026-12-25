// A member's first device (§8.5's invited clause, §7.5's invites; D-ACL-22). A device is consented for its member, so it
// opens the member's own vault and mailbox, only on the word of a device or a recovery key of the member's, or, for the
// member's first device alone, on the invite it joined by. An admission that has neither is consented by nothing an
// admin signs later. So this device's identity key signs none, whoever asks, an app, `ur`, the daemon or a page's host,
// whether the admission goes alone, inside an AuthorityProposal or by a cosign:
//
//	first     no device of the member's that could be its first was admitted before, revoked ones included: the
//	          admission carries SIDECAR_CAPABILITY_INVITED, and this device verified the invite's proof for exactly
//	          this device, key and member (sidecarMemberJoins), else ErrSidecarFirstDeviceProof
//	later     a consented device of the member's stands to confirm the new one, or its recovery key is bound. With
//	          neither, ErrSidecarMemberNoConsent: the member is removed and invited again, which makes a new member_id
//	          with a first device of its own. While that isn't known, since a parked device's park may still lift or
//	          this device is not consented itself at the state it reads, ErrSidecarMemberConsentUnknown
//	invited   on any other admission the bit claims an invite that consents nothing: ErrSidecarInvitedLater
//
// Tagged, ephemeral, read_only and paired devices are never a member's first and are not asked about. A Delegation's
// key admits tagged devices alone, and a recovery key consents what it admits: neither signs here. Every verifier still
// takes an admission without the bit (§7.9), so this is the honest device's rule and not the log's.
//
// On every leg: root Id, no connect type. Nothing here logs an id, a key or an invite.

package sidecar

import (
	"errors"
	"fmt"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The device would be its member's first, and this device holds no verified proof of the invite it joined by.
	ErrSidecarFirstDeviceProof = errors.New("a member's first device is admitted only with its invite's verified proof")
	// None of the member's devices can confirm another and no recovery key is bound, so nothing would ever open what is
	// the member's own.
	ErrSidecarMemberNoConsent = errors.New("the member has no device or recovery key left to confirm this one: remove the member and invite them again")
	// The state does not say yet whether one of the member's devices can still confirm another.
	ErrSidecarMemberConsentUnknown = errors.New("it is not known yet whether one of the member's devices can confirm this one")
	// The invited bit on a device that is not the member's first.
	ErrSidecarInvitedLater = errors.New("an invite admits its member's first device alone")
)

// Whether an admission can be its member's first, as AclState.replayConsent counts one: untagged, neither ephemeral,
// read_only nor paired.
func sidecarFirstDeviceKind(tagCount int, ephemeral bool, capabilities uint32) bool {
	never := bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY | bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED
	return tagCount == 0 && !ephemeral && capabilities&uint32(never) == 0
}

// One device joining as one member's first, by the key it joins with.
type sidecarMemberJoin struct {
	memberId          Id
	sidecarId         Id
	identityKeySha256 [bridge.SigningKeyHashSize]byte
}

// The joins this device verified and is admitting now, each by how many acts hold it. In memory alone: an approval
// taken up again after a restart verifies its proof again.
type sidecarMemberJoins struct {
	stateLock sync.Mutex
	holds     map[sidecarMemberJoin]int

	// taken around an invite's record while it is read and written, so an approval binds it once and a refusal erases it
	// for good
	inviteLock sync.Mutex
}

// Holds a join the caller verified until release, which may be called more than once.
func (self *sidecarMemberJoins) hold(join sidecarMemberJoin) (release func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.holds == nil {
		self.holds = map[sidecarMemberJoin]int{}
	}
	self.holds[join] += 1
	return sync.OnceFunc(func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.holds[join] -= 1
		if self.holds[join] == 0 {
			delete(self.holds, join)
		}
	})
}

// Whether anything holds the join now.
func (self *sidecarMemberJoins) held(join sidecarMemberJoin) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return 0 < self.holds[join]
}

// Refuses, before any key is read, a statement by which a device would be admitted that no one could consent (the file
// header), at the newest verified state. A statement that admits nothing passes, and so does a cosign of a proposal the
// state does not hold open, which no verifier takes.
func (self *Sidecar) checkFirstDeviceSign(signedType bridge.SignedType, body []byte) error {
	authority := self.authority()
	switch signedType {
	case bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL:
		proposal := &protocol.AuthorityProposal{}
		if err := proto.Unmarshal(body, proposal); err != nil {
			return fmt.Errorf("%w: a proposal that does not parse", ErrSidecarSignRefused)
		}
		signedType, body = bridge.SignedType(proposal.GetStatementType()), proposal.GetStatement()
	case bridge.SignedType_SIGNED_AUTHORITY_COSIGN:
		cosign := &protocol.AuthorityCosign{}
		if err := proto.Unmarshal(body, cosign); err != nil {
			return fmt.Errorf("%w: a cosign that does not parse", ErrSidecarSignRefused)
		}
		proposals, ok := authority.(SidecarAuthorityProposals)
		if !ok {
			return nil
		}
		row := proposals.PendingProposal(cosign.GetProposalId())
		signedType, body = bridge.SignedType(row.GetStatementType()), row.GetStatement()
	}
	if signedType != bridge.SignedType_SIGNED_SIDECAR_ADMIT {
		return nil
	}
	admit := &protocol.SidecarAdmit{}
	if err := proto.Unmarshal(body, admit); err != nil {
		return fmt.Errorf("%w: an admission that does not parse", ErrSidecarSignRefused)
	}
	return self.checkFirstDevice(authority, admit, self.memberJoins.held)
}

// checkFirstDeviceSign for one admission, whose join proven answers for.
func (self *Sidecar) checkFirstDevice(authority SidecarAuthority, admit *protocol.SidecarAdmit, proven func(join sidecarMemberJoin) bool) error {
	invited := admit.GetCapabilities()&uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED) != 0
	if !sidecarFirstDeviceKind(len(admit.GetTagIds()), admit.GetEphemeral(), admit.GetCapabilities()) {
		if invited {
			return ErrSidecarInvitedLater
		}
		return nil
	}
	memberId, memberErr := IdFromBytes(admit.GetMemberId())
	sidecarId, sidecarErr := IdFromBytes(admit.GetSidecarId())
	if memberErr != nil || sidecarErr != nil {
		return fmt.Errorf("%w: an admission that names no device or no member", ErrSidecarSignRefused)
	}
	if authority == nil || authority.Pin() == nil {
		return ErrSidecarActNoAuthority
	}

	first, consented, parked := true, false, false
	for _, device := range authority.MemberDevices(memberId) {
		row := device.Row
		if !sidecarFirstDeviceKind(len(device.TagIds), device.Ephemeral, row.GetCapabilities()) {
			continue
		}
		first = false
		if deviceId, err := IdFromBytes(row.GetSidecarId()); err == nil && authority.Consented(deviceId, memberId) {
			consented = true
		}
		if row.GetRevokedAt() == 0 && row.GetParkedAt() != 0 {
			parked = true
		}
	}
	switch {
	case first:
		join := sidecarMemberJoin{memberId: memberId, sidecarId: sidecarId, identityKeySha256: bridge.SigningKeyHash(admit.GetIdentityPublicKey())}
		if !invited || !proven(join) {
			return ErrSidecarFirstDeviceProof
		}
		return nil
	case invited:
		return ErrSidecarInvitedLater
	case consented || authority.CurrentBinding(memberId) != nil:
		return nil
	}
	own, capable := self.approvalCapableAdmission(authority)
	if parked || !capable || !self.consentedFor(authority, own.MemberId) {
		return ErrSidecarMemberConsentUnknown
	}
	return ErrSidecarMemberNoConsent
}

// What keeps this device from admitting the item's device by the same rule, whatever its own right; nil for nothing.
func (self *Sidecar) firstDeviceRefusal(authority SidecarAuthority, item *sidecarApprovalRecord) error {
	if item.Join != nil {
		return self.memberJoinRefusal(authority, item)
	}
	if item.SidecarId == nil || item.MemberId == nil {
		return nil
	}
	return self.checkFirstDevice(authority, &protocol.SidecarAdmit{
		SidecarId:         item.SidecarId.Bytes(),
		IdentityPublicKey: item.IdentityPublicKey,
		MemberId:          item.MemberId.Bytes(),
		Capabilities:      item.Capabilities,
	}, self.memberJoins.held)
}
