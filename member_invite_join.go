//go:build !ios_extension

// A member's first device joins by its invite (§5.6, §7.5's invite block, §8.5's invited clause; QD-072; INST-9), from
// the inviting device's side:
//
//	issue   IssueMemberInvite makes the link's client-only fragment for a bearer api answered, at the pin this device
//	        stands at, and keeps the invite's join secret and role in the core namespace, member-invite/<invite_id>
//	join    the invitee's device posts its join's MAC with its first binding (identity_enroll.go), and api, which holds
//	        no join secret and can make no MAC, answers it beside that binding (SidecarInviteJoin)
//	verify  this device opens an admission item for the device only once the MAC verifies under the secret it kept,
//	        and only for the member's first device; a person still compares the safety number and approves
//	admit   the approval signs the member's MemberAdmit, where the log holds no such member yet, at the invite's role
//	        or at member for one of the AdminSet's, which only an AdminSet signs, then the SidecarAdmit with
//	        SIDECAR_CAPABILITY_INVITED. The join secret is erased once both landed, so one invite consents one device
//
// Any other admin's device holds no join secret and admits the device without the capability, as before.
//
// A kept record is its version (1 byte), when the invite ends (8 bytes, big endian ms), the invite's role (4 bytes,
// big endian) and the join secret (32 bytes). The secret reaches testHookSecret where it is drawn (config_invite.go).

package sidecar

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The kept records' prefix in the core namespace, and their layout's values.
const (
	sidecarMemberInvitePrefix    = "member-invite/"
	sidecarMemberInviteVersion   = 1
	sidecarMemberInviteByteCount = 1 + 8 + 4 + memberInviteSecretByteCount
)

var (
	// Only an Owner's or Admin's standing device issues an invite: it is the one that admits the invitee's first.
	ErrMemberInviteIssuer = errors.New("only an Owner's or Admin's device issues an invite")
	// A link with no client-only part, which a device can neither check the network by nor prove its invite with.
	ErrMemberInviteNoFragment = errors.New("the invite link is cut short: its part after # is missing")
	// An enrollment that an invite does not go with: it admits a new device of a new member alone.
	ErrMemberInviteEnrollment = errors.New("an invite enrolls a new, lasting device with an auth key")
)

// Tunables of the invites a device keeps.
type memberInviteKeepSettings struct {
	// How long past an invite's end its join secret is kept: 30 days, as long as api names a device that waits, since a
	// person may accept on the invite's last day.
	JoinAge time.Duration
}

// The defaults, a fresh value each call.
func defaultMemberInviteKeepSettings() *memberInviteKeepSettings {
	return &memberInviteKeepSettings{JoinAge: 30 * 24 * time.Hour}
}

// An invite api made, which this device makes the link of.
type MemberInviteIssue struct {
	// What POST /network/member-invite answered.
	Bearer string
	// The role the invite names.
	Role bridge.MemberRole
	// When the invite ends.
	ExpireTime time.Time
}

// The role POST /network/member-invite names as word, member for none.
func MemberInviteRole(word string) (bridge.MemberRole, error) {
	if word == "" {
		return bridge.MemberRole_MEMBER_ROLE_MEMBER, nil
	}
	role, ok := bridge.MemberRole_value["MEMBER_ROLE_"+strings.ToUpper(word)]
	if !ok || role == int32(bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED) || word != strings.ToLower(word) {
		return bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED, fmt.Errorf("%w: its role %q", ErrMemberInviteMalformed, word)
	}
	return bridge.MemberRole(role), nil
}

// An issued invite as this device keeps it.
type keptMemberInvite struct {
	inviteId   Id
	expireTime time.Time
	role       bridge.MemberRole
	joinSecret []byte
}

// Zeroes the join secret.
func (self *keptMemberInvite) erase() {
	clear(self.joinSecret)
}

// The record's name.
func memberInviteRecordName(inviteId Id) string {
	return sidecarMemberInvitePrefix + hex.EncodeToString(inviteId.Bytes())
}

// The link a person sends the invitee: issue's bearer with this device's fragment. It is a secret wherever it goes. The
// join secret is kept first, so a link this device handed out is always one it can admit by.
func (self *Sidecar) IssueMemberInvite(issue *MemberInviteIssue) (string, error) {
	if issue == nil || issue.ExpireTime.IsZero() {
		return "", fmt.Errorf("%w: an invite needs its bearer and its end", ErrMemberInviteMalformed)
	}
	bearer, inviteId, err := parseMemberInviteBearer(issue.Bearer)
	if err != nil {
		return "", err
	}
	identity, authority, secrets := self.currentIdentity(), self.authority(), self.currentCoreSecrets()
	if identity == nil || secrets == nil {
		return "", ErrSidecarNoIdentity
	}
	if authority == nil || authority.Pin() == nil {
		return "", ErrSidecarActNoAuthority
	}
	if !self.admitsMembers(authority) {
		return "", ErrMemberInviteIssuer
	}
	anchor, err := self.LogAnchor()
	if err != nil {
		return "", err
	}
	fragment, err := NewMemberInviteFragment(anchor.GenesisSha256, authority.Pin(), identity.SidecarId, identity.IdentityPublicKey)
	if err != nil {
		return "", err
	}
	defer fragment.Erase()
	if err := self.dropEndedMemberInvites(secrets); err != nil {
		return "", err
	}
	record := make([]byte, 0, sidecarMemberInviteByteCount)
	record = append(record, sidecarMemberInviteVersion)
	record = binary.BigEndian.AppendUint64(record, uint64(issue.ExpireTime.UnixMilli()))
	record = binary.BigEndian.AppendUint32(record, uint32(issue.Role))
	record = append(record, fragment.JoinSecret...)
	defer clear(record)
	if err := secrets.Put(memberInviteRecordName(inviteId), record); err != nil {
		return "", err
	}
	return FormatMemberInvite(bearer, fragment)
}

// Drops the invites whose devices api names no longer.
func (self *Sidecar) dropEndedMemberInvites(secrets SidecarSecrets) error {
	names, err := secrets.List(sidecarMemberInvitePrefix)
	if err != nil {
		return err
	}
	ended := self.clock.Now().Add(-defaultMemberInviteKeepSettings().JoinAge)
	for _, name := range names {
		kept, err := readKeptMemberInvite(secrets, name)
		if err != nil {
			return err
		}
		kept.erase()
		if kept.expireTime.Before(ended) {
			if err := secrets.Delete(name); err != nil {
				return err
			}
		}
	}
	return nil
}

// One kept record, ErrSidecarStoreAbsent for none.
func readKeptMemberInvite(secrets SidecarSecrets, name string) (*keptMemberInvite, error) {
	record, err := secrets.Get(name)
	if err != nil {
		return nil, err
	}
	defer clear(record)
	idBytes, hexErr := hex.DecodeString(name[len(sidecarMemberInvitePrefix):])
	inviteId, idErr := IdFromBytes(idBytes)
	if hexErr != nil || idErr != nil || len(record) != sidecarMemberInviteByteCount || record[0] != sidecarMemberInviteVersion {
		return nil, fmt.Errorf("%w: a kept invite", ErrSidecarStoreFailed)
	}
	return &keptMemberInvite{
		inviteId:   inviteId,
		expireTime: time.UnixMilli(int64(binary.BigEndian.Uint64(record[1:9]))),
		role:       bridge.MemberRole(binary.BigEndian.Uint32(record[9:13])),
		joinSecret: append([]byte{}, record[13:]...),
	}, nil
}

// The invite this device issued as inviteId, nil for one it did not, or whose device it admitted already.
func (self *Sidecar) keptMemberInvite(inviteId Id) (*keptMemberInvite, error) {
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return nil, ErrSidecarNoIdentity
	}
	kept, err := readKeptMemberInvite(secrets, memberInviteRecordName(inviteId))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	return kept, err
}

// Whether this device keeps the join secret of the invite, so it can check a device that joins by it.
func (self *Sidecar) keepsMemberInvite(inviteId Id) (bool, error) {
	kept, err := self.keptMemberInvite(inviteId)
	if kept != nil {
		kept.erase()
	}
	return kept != nil, err
}

// Whether join, which api holds beside binding, is made by an invite this device issued, for the first device of
// memberId. False for an invite of another device's, for one used up, and for a MAC that does not verify, which api or
// a device without the link would have made.
func (self *Sidecar) verifiesInviteJoin(authority SidecarAuthority, join *SidecarInviteJoin, binding *SidecarIdentityBinding, memberId Id) (bool, error) {
	if join == nil || binding == nil || 0 < len(authority.MemberDevices(memberId)) {
		return false, nil
	}
	kept, err := self.keptMemberInvite(join.InviteId)
	if kept == nil || err != nil {
		return false, err
	}
	defer kept.erase()
	err = VerifyMemberInviteJoin(&MemberInviteFragment{JoinSecret: kept.joinSecret}, &MemberInviteJoin{
		NetworkId:         binding.NetworkId,
		InviteId:          join.InviteId,
		SidecarId:         binding.SidecarId,
		IdentityPublicKey: binding.IdentityPublicKey,
		MemberId:          memberId,
	}, join.Mac)
	if errors.Is(err, ErrMemberInviteJoinRefused) {
		return false, nil
	}
	return err == nil, err
}

// The role a MemberAdmit signs for an invite's: billing_admin, auditor or member as it stands, and member for one of
// the AdminSet's four, which the Team's Owners sign apart (§7.9's records).
func memberInviteSignedRole(role bridge.MemberRole) bridge.MemberRole {
	switch role {
	case bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN, bridge.MemberRole_MEMBER_ROLE_AUDITOR:
		return role
	}
	return bridge.MemberRole_MEMBER_ROLE_MEMBER
}

// Admits request's device by the invite its MAC verified under when its item opened: the member first, where the log
// holds none, then the device with SIDECAR_CAPABILITY_INVITED. An invite used since admits nothing more by itself, so
// the device goes in, if this device may let it, without the capability.
func (self *Sidecar) admitInvitedDevice(ctx context.Context, authority SidecarAuthority, request *SidecarAdmissionRequest, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	identity := self.currentIdentity()
	if identity == nil {
		return ErrSidecarNoIdentity
	}
	kept, err := self.keptMemberInvite(*request.inviteId)
	if err != nil {
		return err
	}
	capabilities := request.Capabilities &^ uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED)
	if kept != nil {
		defer kept.erase()
		if len(authority.MemberDevices(request.MemberId)) == 0 {
			capabilities |= uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED)
		}
	}
	act, err := self.newAct(origin)
	if err != nil {
		return err
	}
	if _, known := sidecarMemberRole(authority, request.MemberId); !known {
		if kept == nil {
			return ErrSidecarApprovalAuthority
		}
		if err := act.Add(bridge.SignedType_SIGNED_MEMBER_ADMIT, &protocol.MemberAdmit{
			MemberId: request.MemberId.Bytes(),
			Role:     memberInviteSignedRole(kept.role),
		}); err != nil {
			return err
		}
	}
	if err := act.Add(bridge.SignedType_SIGNED_SIDECAR_ADMIT, &protocol.SidecarAdmit{
		NetworkId:         identity.NetworkId.Bytes(),
		SidecarId:         request.SidecarId.Bytes(),
		IdentityPublicKey: request.IdentityPublicKey,
		IdentityAlg:       configIdentityAlgDouble,
		MemberId:          request.MemberId.Bytes(),
		Capabilities:      capabilities,
	}); err != nil {
		return err
	}
	if _, err := act.Run(ctx, check); err != nil {
		return err
	}
	if kept == nil {
		return nil
	}
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return ErrSidecarNoIdentity
	}
	return secrets.Delete(memberInviteRecordName(kept.inviteId))
}

// The invite's side of an enrollment, read before anything is sent: the network the link vouches for goes into
// credential's Anchor, and the invite answers the join's MAC once the device has its ids (joinOf). An invite goes with
// an auth key alone, on a new and lasting device.
func (self *SidecarEnrollCredential) takeInvite() (*MemberInvite, error) {
	text := self.Invite
	self.Invite = ""
	if text == "" {
		return nil, nil
	}
	if self.MintChild != nil || self.ChildJwt != "" || self.Bundle != nil || self.AttestedKeys != nil || self.Anchor != nil || self.Replace {
		return nil, ErrMemberInviteEnrollment
	}
	if self.Ephemeral {
		return nil, ErrMemberInviteJoinEphemeral
	}
	invite, err := ParseMemberInvite(text, nil)
	if err != nil {
		return nil, err
	}
	fragment := invite.Fragment()
	if fragment == nil {
		invite.Erase()
		return nil, ErrMemberInviteNoFragment
	}
	self.Anchor = &SidecarEnrollAnchor{GenesisSha256: fragment.GenesisSha256, HeadVersion: fragment.PinVersion, HeadChain: fragment.PinChain}
	return invite, nil
}

// The join a new device posts with its first binding: the invite's id and the MAC over the network, the device, its key
// and the membership byJwt names. ErrMemberInviteJoinRefused for a token that names no membership, so for a sign-in to
// a network of the person's own.
func (self *MemberInvite) joinOf(byJwt string, networkId Id, sidecarId Id, identityPublicKey []byte) (*SidecarInviteJoin, error) {
	memberId, ok := sidecarJwtMember(byJwt)
	if !ok {
		return nil, fmt.Errorf("%w: the sign-in is not a Team member's", ErrMemberInviteJoinRefused)
	}
	mac, err := self.fragment.JoinMac(&MemberInviteJoin{
		NetworkId:         networkId,
		InviteId:          self.inviteId,
		SidecarId:         sidecarId,
		IdentityPublicKey: identityPublicKey,
		MemberId:          memberId,
	})
	if err != nil {
		return nil, err
	}
	return &SidecarInviteJoin{InviteId: self.inviteId, Mac: mac}, nil
}
