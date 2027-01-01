//go:build !ios_extension

// Letting an invited person into the network (DESIGN §7.5's invites, §7.9's MemberAdmit, §8.5's invited clause): what
// the inviting device keeps, how it checks the join of the person's first device, and the one approval that signs both
// the member and the device.
//
//	keep      Inviter.Link adds the client-only fragment to the bearer api answered, and KeepMemberInvite seals its join
//	          secret under the core's namespace of the network's keychain, one record an invite, beside the email and the
//	          role this device's person typed. The link is shown once, for the person to send; api never sees the fragment,
//	          and a daemon's app makes the link itself, so no daemon answers a secret
//	ask       the invited person's device proves itself with AskToJoin: the join MAC over the network, the invite, its
//	          sidecar_id, its identity key and its member_id, which api carries and can neither make nor check
//	check     TakeMemberJoins verifies each join api lists against the sealed secret and the key the device's own binding
//	          signed. A verified one is an admission item. Anything else is a device without a proof, which nobody here
//	          approves (identity_first_device.go)
//	approve   verified again, then one act: a MemberAdmit where the log does not hold the member yet, and the device's
//	          SidecarAdmit with SIDECAR_CAPABILITY_INVITED. One presence check covers both. Both are kept before either is
//	          posted, so a crash between them leaves the second to post, or a member with no device, whom a second approval
//	          lets in with the device's admission alone
//	end       the secret is erased once the log shows the device admitted, when the item is refused, when the member is
//	          removed, and when the invite ends
//
// An invite lets in one device: from the approval on, its record names it. An admin role is never a MemberAdmit's (§7.9):
// a person invited as one joins as a member, and the role is a change of its own. Nothing here logs an address, an id, a
// link, a secret or a MAC.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The core namespace's records of this file.
const (
	// One an invite this device made, by the invite's id.
	sidecarMemberInvitePrefix = "member-invite/"
	// The join this device asked for with its own invite.
	sidecarMemberAskRecordName = "member-ask"

	sidecarMemberInviteVersion = 1
	sidecarMemberAskVersion    = 1
)

var (
	// This device made no such invite, or erased it: the invite was used, refused or ended, or another device made it.
	ErrSidecarMemberInviteUnknown = errors.New("this device holds no such invite")
	// The invite's time is over.
	ErrSidecarMemberInviteEnded = errors.New("the invite has ended: remove the person and invite them again")
	// The invite was approved for another device.
	ErrSidecarMemberInviteUsed = errors.New("the invite was used for another device")
	// The person was removed after they joined.
	ErrSidecarMemberRemoved = errors.New("the person was removed")
	// The person holds an admin role before their first device: its admission would need signers who hold no proof of the
	// invite.
	ErrSidecarMemberInviteRole = errors.New("the person holds an admin role: make them a member before their first device is let in")
	// What the person confirmed is not what would be signed now.
	ErrSidecarApprovalChanged = errors.New("the network changed since this was shown: look at it again")
)

// An invite this device made, as it keeps it. The join secret is a secret: nothing prints this.
type sidecarMemberInvite struct {
	Version    int    `json:"version"`
	NetworkId  Id     `json:"network_id"`
	InviteId   Id     `json:"invite_id"`
	Email      string `json:"email"`
	Role       int32  `json:"role"`
	MadeAtMs   int64  `json:"made_at_ms"`
	ExpireAtMs int64  `json:"expire_at_ms"`
	JoinSecret []byte `json:"join_secret"`
	// The one device it lets in, from its approval on.
	UsedBySidecarId *Id `json:"used_by_sidecar_id,omitempty"`
}

// Prints nothing of the invite, which holds a secret.
func (self *sidecarMemberInvite) String() string {
	return "sidecarMemberInvite{}"
}

// Keeps the invite out of %#v.
func (self *sidecarMemberInvite) GoString() string {
	return self.String()
}

// Zeroes the join secret.
func (self *sidecarMemberInvite) erase() {
	clear(self.JoinSecret)
}

// Whether the invite has expired.
func (self *sidecarMemberInvite) ended(now time.Time) bool {
	return self.ExpireAtMs <= now.UnixMilli()
}

// The invite as others see it, without its secret.
func (self *sidecarMemberInvite) invite() SidecarMemberInvite {
	role := bridge.MemberRole(self.Role)
	return SidecarMemberInvite{
		InviteId: self.InviteId, Email: self.Email, Role: role, AdmitRole: sidecarMemberAdmitRole(role),
		MadeAt: time.UnixMilli(self.MadeAtMs), ExpireAt: time.UnixMilli(self.ExpireAtMs),
	}
}

// The role a MemberAdmit gives a person invited as role: the AdminSet alone gives its own.
func sidecarMemberAdmitRole(role bridge.MemberRole) bridge.MemberRole {
	if configRoleInAdminSet(role) {
		return bridge.MemberRole_MEMBER_ROLE_MEMBER
	}
	return role
}

// What this device's signature is worth on a MemberAdmit that gives memberId role.
func (self *Sidecar) memberAdmitSigning(authority SidecarAuthority, memberId Id, role bridge.MemberRole) SidecarAdmissionSigning {
	identity := self.currentIdentity()
	members, ok := authority.(SidecarMemberAuthority)
	if _, capable := self.approvalCapableAdmission(authority); identity == nil || !ok || !capable {
		return SidecarAdmissionSigning{}
	}
	return members.MemberAdmitSigning(identity.SidecarId, memberId, role)
}

// Whether this device may let in a person invited as role, asked before an invite is made, since it would fail only when
// the person joins: an Owner's or Admin's, an Owner's for Billing admin, and one with people for a member alone. nil
// when it may, ErrSidecarApprovalAuthority when not.
func (self *Sidecar) CheckMemberInviteRole(role bridge.MemberRole) error {
	authority := self.authority()
	if authority == nil {
		return ErrSidecarActNoAuthority
	}
	admitRole := sidecarMemberAdmitRole(role)
	if !self.memberAdmitSigning(authority, Id{}, admitRole).Counts {
		return ErrSidecarApprovalAuthority
	}
	if role != admitRole && !self.memberAdmitSigning(authority, Id{}, bridge.MemberRole_MEMBER_ROLE_AUDITOR).Counts {
		// one who joins as a member and is made an admin next: an invite of an Owner's or Admin's, whom Auditor tells
		// from one with people alone
		return ErrSidecarApprovalAuthority
	}
	return nil
}

// What an invite's link says of the device that makes it and of its network. Nothing of it is a secret, so a daemon may
// answer it to its app.
type SidecarInviter struct {
	GenesisSha256     []byte
	Pin               *bridge.AuthPin
	SidecarId         Id
	IdentityPublicKey []byte
}

// This device as an inviter. ErrSidecarApprovalAuthority where it may let no new person in, so a caller asks before it
// has api make an invite nobody could approve. CheckMemberInviteRole says whether it may as the role invited.
func (self *Sidecar) Inviter() (*SidecarInviter, error) {
	authority, identity := self.authority(), self.currentIdentity()
	if authority == nil || authority.Pin() == nil {
		return nil, ErrSidecarActNoAuthority
	}
	if identity == nil || !self.memberAdmitSigning(authority, Id{}, bridge.MemberRole_MEMBER_ROLE_MEMBER).Counts {
		return nil, ErrSidecarApprovalAuthority
	}
	genesisSha256, err := self.followedGenesis()
	if err != nil {
		return nil, err
	}
	return &SidecarInviter{
		GenesisSha256: genesisSha256, Pin: authority.Pin(), SidecarId: identity.SidecarId, IdentityPublicKey: identity.IdentityPublicKey,
	}, nil
}

// The whole link of the invite api answered bearer for, with a join secret drawn now. The link is a secret on its way
// to the invited person alone: nobody shows it before KeepMemberInvite took it, and no request to api carries it.
func (self *SidecarInviter) Link(bearer string) (string, error) {
	invite, err := ParseMemberInvite(bearer, nil)
	if err != nil {
		return "", err
	}
	defer invite.Erase()
	if invite.Fragment() != nil {
		return "", ErrMemberInviteMalformed
	}
	fragment, err := NewMemberInviteFragment(self.GenesisSha256, self.Pin, self.SidecarId, self.IdentityPublicKey)
	if err != nil {
		return "", err
	}
	defer fragment.Erase()
	return FormatMemberInvite(invite.Bearer(), fragment)
}

// Seals what this device needs to check the join of whoever uses link, which this device's Inviter made for the person
// its person named. A link of another network or another device's is refused: nobody could approve a device from it here.
// The link itself is not kept.
func (self *Sidecar) KeepMemberInvite(link string, email string, role bridge.MemberRole, expireAt time.Time) error {
	inviter, err := self.Inviter()
	if err != nil {
		return err
	}
	invite, err := ParseMemberInvite(link, nil)
	if err != nil {
		return err
	}
	defer invite.Erase()
	now := self.clock.Now()
	// api's word for the end, never later than an invite may last
	if latest := now.Add(DefaultMemberInviteSettings().MaxAge); expireAt.After(latest) {
		expireAt = latest
	}
	fragment := invite.Fragment()
	if fragment == nil || !strings.Contains(email, "@") || !expireAt.After(now) || role == bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED ||
		bridge.MemberRole_name[int32(role)] == "" {
		return ErrMemberInviteMalformed
	}
	if err := self.CheckMemberInviteRole(role); err != nil {
		return err
	}
	identityKeySha256 := bridge.SigningKeyHash(inviter.IdentityPublicKey)
	if !bytes.Equal(fragment.GenesisSha256, inviter.GenesisSha256) || fragment.InviterSidecarId != inviter.SidecarId ||
		!bytes.Equal(fragment.InviterIdentityKeySha256, identityKeySha256[:]) {
		return ErrSidecarMemberInviteUnknown
	}
	identity, secrets := self.currentIdentity(), self.currentCoreSecrets()
	if identity == nil || secrets == nil {
		return ErrSidecarNoIdentity
	}
	self.memberJoins.inviteLock.Lock()
	defer self.memberJoins.inviteLock.Unlock()
	return self.putMemberInvite(secrets, &sidecarMemberInvite{
		Version: sidecarMemberInviteVersion, NetworkId: identity.NetworkId, InviteId: invite.InviteId(), Email: email, Role: int32(role),
		MadeAtMs: now.UnixMilli(), ExpireAtMs: expireAt.UnixMilli(), JoinSecret: fragment.JoinSecret,
	})
}

// Stores an invite among the secrets and clears the encoded copy.
func (self *Sidecar) putMemberInvite(secrets SidecarSecrets, invite *sidecarMemberInvite) error {
	record, err := json.Marshal(invite)
	if err != nil {
		return err
	}
	defer clear(record)
	return secrets.Put(sidecarMemberInvitePrefix+invite.InviteId.String(), record)
}

// The invite's record, for its own network alone. ErrSidecarMemberInviteUnknown for none.
func (self *Sidecar) memberInvite(inviteId Id) (*sidecarMemberInvite, error) {
	identity, secrets := self.currentIdentity(), self.currentCoreSecrets()
	if identity == nil || secrets == nil {
		return nil, ErrSidecarNoIdentity
	}
	record, err := secrets.Get(sidecarMemberInvitePrefix + inviteId.String())
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, ErrSidecarMemberInviteUnknown
	}
	if err != nil {
		return nil, err
	}
	defer clear(record)
	invite := &sidecarMemberInvite{}
	if json.Unmarshal(record, invite) != nil || invite.Version != sidecarMemberInviteVersion || invite.InviteId != inviteId ||
		invite.NetworkId != identity.NetworkId || len(invite.JoinSecret) != memberInviteSecretByteCount {
		invite.erase()
		return nil, fmt.Errorf("%w: an invite's record", ErrSidecarStoreFailed)
	}
	testHookSecret("invite_join_secret", invite.JoinSecret)
	return invite, nil
}

// The ids of the invites this device keeps.
func (self *Sidecar) memberInviteIds() ([]Id, error) {
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return nil, ErrSidecarNoIdentity
	}
	names, err := secrets.List(sidecarMemberInvitePrefix)
	if err != nil {
		return nil, err
	}
	inviteIds := make([]Id, 0, len(names))
	for _, name := range names {
		inviteId, err := ParseId(strings.TrimPrefix(name, sidecarMemberInvitePrefix))
		if err != nil {
			return nil, fmt.Errorf("%w: an invite's record", ErrSidecarStoreFailed)
		}
		inviteIds = append(inviteIds, inviteId)
	}
	return inviteIds, nil
}

// The invites this device made that can still let a device in, the newest first.
func (self *Sidecar) MemberInvites() ([]*SidecarMemberInvite, error) {
	inviteIds, err := self.memberInviteIds()
	if err != nil {
		return nil, err
	}
	now := self.clock.Now()
	invites := []*SidecarMemberInvite{}
	for _, inviteId := range inviteIds {
		kept, err := self.memberInvite(inviteId)
		if errors.Is(err, ErrSidecarMemberInviteUnknown) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !kept.ended(now) {
			invite := kept.invite()
			invites = append(invites, &invite)
		}
		kept.erase()
	}
	slices.SortStableFunc(invites, func(a *SidecarMemberInvite, b *SidecarMemberInvite) int {
		return b.MadeAt.Compare(a.MadeAt)
	})
	return invites, nil
}

// Erases an invite this device made, and with it the only way anyone can approve a device from it. One it does not hold
// is no error.
func (self *Sidecar) ForgetMemberInvite(inviteId Id) error {
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return ErrSidecarNoIdentity
	}
	self.memberJoins.inviteLock.Lock()
	defer self.memberJoins.inviteLock.Unlock()
	return secrets.Delete(sidecarMemberInvitePrefix + inviteId.String())
}

// Binds the invite to the one device it lets in, or lets go of that device's binding: ErrSidecarMemberInviteUsed where
// another device holds it, so of two approvals at once one alone signs.
func (self *Sidecar) bindMemberInvite(inviteId Id, sidecarId Id, bound bool) error {
	self.memberJoins.inviteLock.Lock()
	defer self.memberJoins.inviteLock.Unlock()
	invite, err := self.memberInvite(inviteId)
	if err != nil {
		return err
	}
	defer invite.erase()
	if invite.UsedBySidecarId != nil && *invite.UsedBySidecarId != sidecarId {
		return ErrSidecarMemberInviteUsed
	}
	if bound == (invite.UsedBySidecarId != nil) {
		return nil
	}
	invite.UsedBySidecarId = nil
	if bound {
		invite.UsedBySidecarId = &sidecarId
	}
	return self.putMemberInvite(self.currentCoreSecrets(), invite)
}

// The item's join as this device verifies it now, with its invite, which the caller erases: the invite is this device's,
// has not ended and was not used for another device, and the MAC is its secret's over exactly this network, invite,
// device, key and member. Nothing of it is api's word.
func (self *Sidecar) provenMemberJoin(item *sidecarApprovalRecord) (*sidecarMemberInvite, sidecarMemberJoin, error) {
	if item.Join == nil || item.SidecarId == nil || item.MemberId == nil {
		return nil, sidecarMemberJoin{}, ErrSidecarFirstDeviceProof
	}
	invite, err := self.memberInvite(item.Join.InviteId)
	if err != nil {
		return nil, sidecarMemberJoin{}, err
	}
	err = func() error {
		if invite.ended(self.clock.Now()) {
			return ErrSidecarMemberInviteEnded
		}
		if invite.UsedBySidecarId != nil && *invite.UsedBySidecarId != *item.SidecarId {
			return ErrSidecarMemberInviteUsed
		}
		return VerifyMemberInviteJoin(&MemberInviteFragment{JoinSecret: invite.JoinSecret}, &MemberInviteJoin{
			NetworkId: invite.NetworkId, InviteId: invite.InviteId, SidecarId: *item.SidecarId,
			IdentityPublicKey: item.IdentityPublicKey, MemberId: *item.MemberId,
		}, item.Join.Mac)
	}()
	if err != nil {
		invite.erase()
		return nil, sidecarMemberJoin{}, err
	}
	return invite, sidecarMemberJoin{
		memberId: *item.MemberId, sidecarId: *item.SidecarId, identityKeySha256: bridge.SigningKeyHash(item.IdentityPublicKey),
	}, nil
}

// What keeps this device from letting the item's invited person in, at the state authority holds; nil for nothing.
func (self *Sidecar) memberJoinRefusal(authority SidecarAuthority, item *sidecarApprovalRecord) error {
	invite, join, err := self.provenMemberJoin(item)
	if err != nil {
		return err
	}
	invite.erase()
	members, ok := authority.(SidecarMemberAuthority)
	if !ok {
		return ErrSidecarApprovalAuthority
	}
	role, stands := members.MemberRole(join.memberId)
	switch {
	case !stands && item.Join.MemberStood:
		return ErrSidecarMemberRemoved
	case stands && configRoleInAdminSet(role):
		return ErrSidecarMemberInviteRole
	}
	return self.checkFirstDevice(authority, &protocol.SidecarAdmit{
		SidecarId:         join.sidecarId.Bytes(),
		IdentityPublicKey: item.IdentityPublicKey,
		MemberId:          join.memberId.Bytes(),
		Capabilities:      item.joinCapabilities(),
	}, func(proven sidecarMemberJoin) bool { return proven == join })
}

// What this device's signature is worth on letting the item's invited person in: on the MemberAdmit where the log does
// not hold them yet, whose signers admit the device too, else on the device's admission.
func (self *Sidecar) memberJoinSigning(authority SidecarAuthority, item *sidecarApprovalRecord) SidecarAdmissionSigning {
	members, ok := authority.(SidecarMemberAuthority)
	if !ok || item.MemberId == nil {
		return SidecarAdmissionSigning{}
	}
	if _, stands := members.MemberRole(*item.MemberId); stands {
		return self.admissionWorth(authority, item)
	}
	if item.Join == nil {
		return SidecarAdmissionSigning{}
	}
	kept, err := self.memberInvite(item.Join.InviteId)
	if err != nil {
		return SidecarAdmissionSigning{}
	}
	defer kept.erase()
	return self.memberAdmitSigning(authority, *item.MemberId, kept.invite().AdmitRole)
}

// What the item shows of its invite, from this device's own record; nil for an item that came with none, or whose
// invite is gone.
func (self *Sidecar) approvalInvite(authority SidecarAuthority, item *sidecarApprovalRecord) *SidecarApprovalInvite {
	if item.Join == nil || item.MemberId == nil {
		return nil
	}
	kept, err := self.memberInvite(item.Join.InviteId)
	if err != nil {
		return nil
	}
	defer kept.erase()
	invite := &SidecarApprovalInvite{SidecarMemberInvite: kept.invite()}
	if members, ok := authority.(SidecarMemberAuthority); ok {
		_, invite.MemberStands = members.MemberRole(*item.MemberId)
	}
	return invite
}

// Decides an invited person's first device: deny erases the invite, so nobody approves it later, and approve signs the
// member and the device in one act (the file header).
func (self *Sidecar) decideMemberJoin(ctx context.Context, item *sidecarApprovalRecord, decision string, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	if decision != SidecarDecisionApprove {
		return self.ForgetMemberInvite(item.Join.InviteId)
	}
	invite, join, err := self.provenMemberJoin(item)
	if err != nil {
		return err
	}
	defer invite.erase()
	admitRole := invite.invite().AdmitRole
	standing := func() (bool, error) {
		authority := self.authority()
		if authority == nil {
			return false, ErrSidecarActNoAuthority
		}
		if err := self.memberJoinRefusal(authority, item); err != nil {
			return false, err
		}
		if signing := self.memberJoinSigning(authority, item); !signing.Counts || 1 < signing.SignaturesNeeded {
			return false, ErrSidecarApprovalAuthority
		}
		_, stands := authority.(SidecarMemberAuthority).MemberRole(join.memberId)
		return stands, nil
	}
	stands, err := standing()
	if err != nil {
		return err
	}
	// a person removed, or a device signed out, since the item opened: neither is in the log yet, so api alone can say it
	identity := self.currentIdentity()
	if identity == nil {
		return ErrSidecarNoIdentity
	}
	binding, err := self.waitingDeviceBinding(ctx, identity, join.sidecarId)
	if err != nil {
		return err
	}
	if !bytes.Equal(binding.IdentityPublicKey, item.IdentityPublicKey) {
		return ErrSidecarApprovalChanged
	}

	act, err := self.newAct(origin)
	if err != nil {
		return err
	}
	if !stands {
		if err := act.Add(bridge.SignedType_SIGNED_MEMBER_ADMIT, &protocol.MemberAdmit{MemberId: join.memberId.Bytes(), Role: admitRole}); err != nil {
			return err
		}
	}
	if err := act.Add(bridge.SignedType_SIGNED_SIDECAR_ADMIT, &protocol.SidecarAdmit{
		NetworkId:         act.identity.NetworkId.Bytes(),
		SidecarId:         join.sidecarId.Bytes(),
		IdentityPublicKey: item.IdentityPublicKey,
		IdentityAlg:       configIdentityAlgDouble,
		MemberId:          join.memberId.Bytes(),
		Capabilities:      item.joinCapabilities(),
	}); err != nil {
		return err
	}
	// a person takes their time at the presence check: what they were shown must still hold when the first is signed
	act.ready = func() error {
		now, err := standing()
		if err == nil && now != stands {
			return ErrSidecarApprovalChanged
		}
		return err
	}
	if err := self.bindMemberInvite(invite.InviteId, join.sidecarId, true); err != nil {
		return err
	}
	release := self.memberJoins.hold(join)
	defer release()
	pins, err := act.Run(ctx, check)
	if !stands && 0 < len(pins) {
		// the member landed: one the log holds no longer from here on was removed
		if standErr := self.editAlarmRecord(func(record *sidecarAlarmRecord) bool {
			for _, held := range record.Items {
				if held.ItemId == item.ItemId && held.Join != nil {
					held.Join.MemberStood = true
				}
			}
			return true
		}); standErr != nil {
			return standErr
		}
	}
	release()
	if err != nil && !errors.Is(err, ErrSidecarActPending) {
		self.releaseMemberInvite(invite.InviteId, join)
	}
	return err
}

// Lets go of the invite's binding after an approval that failed, unless another approval of the same join runs or left
// its admission to post.
func (self *Sidecar) releaseMemberInvite(inviteId Id, join sidecarMemberJoin) {
	admitting, err := self.pendingAdmissions()
	if err == nil && !self.memberJoins.held(join) && !slices.Contains(admitting, join.sidecarId) {
		err = self.bindMemberInvite(inviteId, join.sidecarId, false)
	}
	if err != nil && !errors.Is(err, ErrSidecarMemberInviteUnknown) {
		self.log.Warningf("[identity]an invite stays bound to the device whose approval failed: %s", err)
	}
}

// A device's join as api lists it (GET /network/member-invite-joins): its word alone, until TakeMemberJoins checks it.
type SidecarMemberJoin struct {
	SidecarId Id
	MemberId  Id
	InviteId  Id
	Mac       []byte
}

// What TakeMemberJoins made of one join.
type SidecarMemberJoinResult struct {
	SidecarId Id
	// The admission item the verified join is; nil with Err.
	ApprovalId *Id
	// Why the device has no proof this device can take: ErrSidecarMemberInviteUnknown for an invite another device made,
	// ErrMemberInviteJoinRefused for a MAC that does not verify, ErrSidecarMemberInviteEnded, ErrSidecarMemberInviteUsed,
	// ErrSidecarMemberRemoved, ErrSidecarAdmissionSettled, ErrSidecarAdmissionIdentity, or api's failure to answer for the
	// device. None is the person's error.
	Err error
}

// Takes every join api lists now, in api's order: one that verifies becomes an admission item, which PendingApprovals
// lists, and an item whose join api lists no more, its person or device refused or removed, leaves. A read: nothing is
// signed.
func (self *Sidecar) TakeMemberJoins(ctx context.Context, joins []*SidecarMemberJoin) ([]*SidecarMemberJoinResult, error) {
	identity, authority := self.currentIdentity(), self.authority()
	if identity == nil || authority == nil || authority.Pin() == nil {
		return nil, ErrSidecarActNoAuthority
	}
	if err := self.settleMemberInvites(authority); err != nil {
		return nil, err
	}
	results := make([]*SidecarMemberJoinResult, 0, len(joins))
	taken := map[Id]bool{}
	for _, join := range joins {
		if join == nil {
			continue
		}
		result := &SidecarMemberJoinResult{SidecarId: join.SidecarId}
		item, err := self.takeMemberJoin(ctx, identity, authority, join)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			result.Err = err
		} else {
			result.ApprovalId = &item.ItemId
			taken[item.ItemId] = true
		}
		results = append(results, result)
	}
	return results, self.editAlarmRecord(func(record *sidecarAlarmRecord) bool {
		count := len(record.Items)
		record.Items = slices.DeleteFunc(record.Items, func(item *sidecarApprovalRecord) bool {
			return item.Join != nil && !item.Decided && !taken[item.ItemId]
		})
		return len(record.Items) != count
	})
}

// The bits of the invited device's admission: invited, and browser where the item says so.
func (self *sidecarApprovalRecord) joinCapabilities() uint32 {
	return uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED) | self.Capabilities&configCapabilityBrowser
}

// Whether join is the one the item came with.
func (self *sidecarApprovalRecord) sameJoin(join *SidecarMemberJoin) bool {
	return join != nil && self.Join != nil && self.SidecarId != nil && self.MemberId != nil && *self.SidecarId == join.SidecarId &&
		*self.MemberId == join.MemberId && self.Join.InviteId == join.InviteId && bytes.Equal(self.Join.Mac, join.Mac)
}

// One join's admission item, opened if it is new. Verified before it is kept, by the key the device's own binding signed.
func (self *Sidecar) takeMemberJoin(ctx context.Context, identity *SidecarIdentity, authority SidecarAuthority, join *SidecarMemberJoin) (*sidecarApprovalRecord, error) {
	sidecarId, memberId := join.SidecarId, join.MemberId
	item := &sidecarApprovalRecord{
		Kind: SidecarApprovalAdmission, SidecarId: &sidecarId, MemberId: &memberId,
		Capabilities: uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED),
		Join:         &sidecarMemberJoinProof{InviteId: join.InviteId, Mac: bytes.Clone(join.Mac)},
		RaisedAtMs:   self.clock.Now().UnixMilli(),
	}
	if sidecarAdmissionSettled(authority, item) {
		return nil, ErrSidecarAdmissionSettled
	}
	// an invite this device does not hold asks api nothing
	invite, err := self.memberInvite(join.InviteId)
	if err != nil {
		return nil, err
	}
	invite.erase()
	record, err := self.readAlarmRecord()
	if err != nil {
		return nil, err
	}
	if index := slices.IndexFunc(record.Items, func(held *sidecarApprovalRecord) bool { return held.sameJoin(join) }); 0 <= index {
		held := record.Items[index]
		if err := self.checkTakenJoin(authority, held); err != nil {
			return nil, err
		}
		return held, nil
	}

	binding, err := self.waitingDeviceBinding(ctx, identity, sidecarId)
	if err != nil {
		return nil, err
	}
	item.IdentityPublicKey, item.Capabilities = binding.IdentityPublicKey, item.Capabilities|binding.browserCapability()
	if err := self.checkTakenJoin(authority, item); err != nil {
		return nil, err
	}
	subject := slices.Concat(sidecarId.Bytes(), item.IdentityPublicKey, join.InviteId.Bytes(), memberId.Bytes())
	item.ItemId = sidecarApprovalItemId(SidecarApprovalAdmission, subject, 0)
	return item, self.editAlarmRecord(func(record *sidecarAlarmRecord) bool {
		record.open(item)
		return true
	})
}

// Whether the item's proof stands and its person was not removed. What else keeps this device from approving it, the
// item says.
func (self *Sidecar) checkTakenJoin(authority SidecarAuthority, item *sidecarApprovalRecord) error {
	invite, _, err := self.provenMemberJoin(item)
	if err != nil {
		return err
	}
	invite.erase()
	if err := self.memberJoinRefusal(authority, item); errors.Is(err, ErrSidecarMemberRemoved) {
		return err
	}
	return nil
}

// Brings the kept invites and their items to the state authority holds: a used invite, a removed person's and an ended
// one's are erased, and an approval whose admission never landed waits again. removedMemberIds are those the newest
// entries removed, whom a later state need not show. Nothing here asks api.
func (self *Sidecar) settleMemberInvites(authority SidecarAuthority, removedMemberIds ...Id) error {
	inviteIds, err := self.memberInviteIds()
	if err != nil {
		return err
	}
	record, err := self.readAlarmRecord()
	if err != nil {
		return err
	}
	joined := slices.DeleteFunc(slices.Clone(record.Items), func(item *sidecarApprovalRecord) bool {
		return item.Join == nil || item.SidecarId == nil || item.MemberId == nil
	})
	if len(inviteIds) == 0 && len(joined) == 0 {
		return nil
	}

	var admitting []Id
	if slices.ContainsFunc(joined, func(item *sidecarApprovalRecord) bool { return item.Decided }) {
		if admitting, err = self.pendingAdmissions(); err != nil {
			return err
		}
	}
	erased := map[Id]bool{}
	settled, stood, waiting := map[Id]bool{}, map[Id]bool{}, map[Id]bool{}
	members, _ := authority.(SidecarMemberAuthority)
	for _, item := range joined {
		stands := false
		if members != nil {
			_, stands = members.MemberRole(*item.MemberId)
		}
		switch {
		case sidecarAdmissionSettled(authority, item), item.Join.MemberStood && !stands, slices.Contains(removedMemberIds, *item.MemberId),
			item.Decided && item.Decision != SidecarDecisionApprove:
			settled[item.ItemId] = true
			erased[item.Join.InviteId] = true
			continue
		case stands && !item.Join.MemberStood:
			stood[item.ItemId] = true
		}
		if item.Decided && !slices.Contains(admitting, *item.SidecarId) {
			waiting[item.ItemId] = true
		}
	}
	now := self.clock.Now()
	for _, inviteId := range inviteIds {
		invite, err := self.memberInvite(inviteId)
		if errors.Is(err, ErrSidecarMemberInviteUnknown) {
			continue
		}
		if err != nil {
			return err
		}
		if invite.ended(now) {
			erased[inviteId] = true
		}
		invite.erase()
	}
	for inviteId := range erased {
		if err := self.ForgetMemberInvite(inviteId); err != nil {
			return err
		}
	}
	if len(settled) == 0 && len(stood) == 0 && len(waiting) == 0 {
		return nil
	}
	return self.editAlarmRecord(func(record *sidecarAlarmRecord) bool {
		record.Items = slices.DeleteFunc(record.Items, func(item *sidecarApprovalRecord) bool { return settled[item.ItemId] })
		for _, item := range record.Items {
			if item.Join == nil {
				continue
			}
			item.Join.MemberStood = item.Join.MemberStood || stood[item.ItemId]
			if waiting[item.ItemId] {
				item.Decided, item.Decision = false, ""
			}
		}
		return true
	})
}

// Settles the invites at an entry that may have let a person or a device in, or removed one.
func sidecarAdmissionEntryApplied(self *Sidecar, authority SidecarAuthority, entry *SidecarAuthorityEntry) {
	if entry == nil {
		return
	}
	// a base may stand in for entries this device never read
	moved, removed := entry.Kind == bridge.AuthEntryKindBase, []Id{}
	for _, effect := range entry.Effects {
		switch effect.Type {
		case bridge.SignedType_SIGNED_MEMBER_ADMIT, bridge.SignedType_SIGNED_SIDECAR_ADMIT:
			moved = true
		case bridge.SignedType_SIGNED_MEMBER_REVOKE:
			revoke := &bridge.MemberRevoke{}
			if proto.Unmarshal(effect.Body, revoke) != nil {
				continue
			}
			if memberId, err := IdFromBytes(revoke.GetMemberId()); err == nil {
				moved, removed = true, append(removed, memberId)
			}
		}
	}
	if !moved {
		return
	}
	if err := self.settleMemberInvites(authority, removed...); err != nil && !errors.Is(err, ErrSidecarNoIdentity) {
		self.log.Warningf("[identity]the kept invites were not brought to the newest state: %s", err)
	}
}

// The devices whose admission this device signed and that has not landed.
func (self *Sidecar) pendingAdmissions() ([]Id, error) {
	pendings, err := self.pendingStatements()
	if err != nil {
		return nil, err
	}
	sidecarIds := []Id{}
	for _, pending := range pendings {
		signed, admit := &bridge.Signed{}, &protocol.SidecarAdmit{}
		if proto.Unmarshal(pending.signed, signed) != nil || bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_SIDECAR_ADMIT ||
			proto.Unmarshal(signed.GetBody(), admit) != nil {
			continue
		}
		if sidecarId, err := IdFromBytes(admit.GetSidecarId()); err == nil {
			sidecarIds = append(sidecarIds, sidecarId)
		}
	}
	return sidecarIds, nil
}

// The alarm record as it is now.
func (self *Sidecar) readAlarmRecord() (*sidecarAlarmRecord, error) {
	self.alarms.stateLock.Lock()
	defer self.alarms.stateLock.Unlock()
	return self.loadAlarmRecord()
}

// Runs edit on the alarm record under its lock and keeps it if edit changed it. edit calls nothing outside the record.
func (self *Sidecar) editAlarmRecord(edit func(record *sidecarAlarmRecord) (changed bool)) error {
	self.alarms.stateLock.Lock()
	defer self.alarms.stateLock.Unlock()
	record, err := self.loadAlarmRecord()
	if err != nil {
		return err
	}
	if !edit(record) {
		return nil
	}
	return self.persistAlarmRecord(record)
}

// The join this device asked for, kept until the log answers it: no secret, since the MAC proves this device alone.
type sidecarMemberAsk struct {
	Version   int    `json:"version"`
	NetworkId Id     `json:"network_id"`
	SidecarId Id     `json:"sidecar_id"`
	InviteId  Id     `json:"invite_id"`
	MemberId  Id     `json:"member_id"`
	Mac       []byte `json:"mac"`
	// When this device asked, in unix milliseconds.
	AskedAtMs int64 `json:"asked_at_ms,omitempty"`
	// When it was last sent, and when api last took it, in unix milliseconds; 0 for never.
	TriedAtMs int64 `json:"tried_at_ms,omitempty"`
	SentAtMs  int64 `json:"sent_at_ms,omitempty"`
}

// Asks to be let in as the first device of memberId, the membership api made when the person accepted invite with their
// own sign-in: the MAC under the link's join secret over this network, invite, device, key and member. The secret is
// erased here, whatever happens. The device anchors to the link's genesis and position, unless it has an anchor already: one whose
// network does not chain to that genesis asks nothing, and neither does an ephemeral one, which the host names. A failed
// post goes again while the device waits (followMemberAsk).
func (self *Sidecar) AskToJoin(ctx context.Context, invite *MemberInvite, memberId Id, ephemeral bool) error {
	if invite == nil {
		return ErrMemberInviteMalformed
	}
	defer invite.Erase()
	fragment := invite.Fragment()
	if fragment == nil {
		return ErrMemberInviteMalformed
	}
	// an enrollment answers once it is written down, and the run loop's next pass takes the identity from there and then
	// installs its token: an ask between the two would have nothing to post with
	if err := self.WaitSettled(ctx); err != nil {
		return err
	}
	identity, secrets := self.currentIdentity(), self.currentCoreSecrets()
	if identity == nil || secrets == nil {
		return ErrSidecarNoIdentity
	}
	mac, err := fragment.JoinMac(&MemberInviteJoin{
		NetworkId: identity.NetworkId, InviteId: invite.InviteId(), SidecarId: identity.SidecarId,
		IdentityPublicKey: identity.IdentityPublicKey, MemberId: memberId, Ephemeral: ephemeral,
	})
	if err != nil {
		return err
	}
	// a device whose enrollment brought no anchor has none until it read the log. The link's is better than the log's
	// own word: it came from the person's team, and api never saw it
	if err := self.anchorToInvite(fragment); err != nil {
		return err
	}
	done, err := self.takeMemberAskTurn(ctx)
	if err != nil {
		return err
	}
	defer done()
	if err := putMemberAsk(secrets, &sidecarMemberAsk{
		Version: sidecarMemberAskVersion, NetworkId: identity.NetworkId, SidecarId: identity.SidecarId, InviteId: invite.InviteId(),
		MemberId: memberId, Mac: mac, AskedAtMs: self.clock.Now().UnixMilli(),
	}); err != nil {
		return err
	}
	defer self.memberAsks.Update(func(count uint64) uint64 { return count + 1 })
	return self.resendJoin(ctx)
}

// AskToJoin as the member this device's own client token names, for a host that has no sign-in of the person's, as a
// page's Worker. api takes the join for that member alone.
func (self *Sidecar) AskToJoinAsBound(ctx context.Context, invite *MemberInvite) error {
	if invite == nil {
		return ErrMemberInviteMalformed
	}
	memberId, ok := Id{}, false
	if self.sidecarApi != nil {
		// the token of an enrollment that has just answered, as in AskToJoin
		if err := self.WaitSettled(ctx); err != nil {
			invite.Erase()
			return err
		}
		memberId, ok = SidecarTokenMemberId(self.sidecarApi.currentByJwt())
	}
	if !ok {
		invite.Erase()
		return ErrSidecarNoIdentity
	}
	return self.AskToJoin(ctx, invite, memberId, false)
}

// Waits for the turn to read, send and keep this device's join, and answers what gives it back.
func (self *Sidecar) takeMemberAskTurn(ctx context.Context) (func(), error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case self.memberAskTurn <- struct{}{}:
	}
	return func() { <-self.memberAskTurn }, nil
}

// Stores the ask to join that this device made in its network's secrets.
func putMemberAsk(secrets SidecarSecrets, ask *sidecarMemberAsk) error {
	record, err := json.Marshal(ask)
	if err != nil {
		return err
	}
	return secrets.Put(sidecarMemberAskRecordName, record)
}

// Sends the join this device asked for again, which api answers alike, and forgets it once the log holds the device.
// Nothing where this device asked for none.
func (self *Sidecar) ResendJoin(ctx context.Context) error {
	done, err := self.takeMemberAskTurn(ctx)
	if err != nil {
		return err
	}
	defer done()
	return self.resendJoin(ctx)
}

// ResendJoin in the caller's turn.
func (self *Sidecar) resendJoin(ctx context.Context) error {
	// the network that the ask was read in, whatever this device is in once api answered
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return ErrSidecarNoIdentity
	}
	ask, err := self.memberAsk()
	if err != nil || ask == nil {
		return err
	}
	if authority := self.authority(); authority != nil && authority.Admission(ask.SidecarId) != nil {
		return secrets.Delete(sidecarMemberAskRecordName)
	}
	if self.sidecarApi == nil {
		return ErrSidecarClosed
	}
	err = self.sidecarApi.MemberInviteJoin(ctx, ask.InviteId, ask.SidecarId, ask.Mac)
	if errors.Is(err, ErrSidecarApiNoToken) {
		// nothing was sent, so the join stays due, and the generation that brings the token sends it as it starts
		return err
	}
	ask.TriedAtMs = self.clock.Now().UnixMilli()
	if err == nil {
		ask.SentAtMs = ask.TriedAtMs
	}
	// a record that keeps no time sends the join sooner again
	if putErr := putMemberAsk(secrets, ask); putErr != nil {
		self.log.Warningf("[identity]the time of a join was not kept: %s", putErr)
	}
	return err
}

// Records what an invite's link vouches for, the genesis and the log's position when it was made, as this sidecar's
// anchor: a log that ends below that position, from before a removal, is then refused. As TrustFirstUse, it replaces none.
func (self *Sidecar) anchorToInvite(fragment *MemberInviteFragment) error {
	anchor, err := sidecarAnchorOfCredential(&SidecarEnrollCredential{Anchor: fragment.EnrollAnchor()}, nil)
	if err != nil {
		return err
	}
	secrets, err := self.anchorSecrets()
	if err != nil {
		return err
	}
	return anchorOnceInSecrets(secrets, anchor)
}

// How long after a join it goes again, taken being whether api took it.
func (self *SidecarSettings) memberJoinInterval(taken bool) time.Duration {
	switch {
	case taken && 0 < self.MemberJoinInterval:
		return self.MemberJoinInterval
	case taken:
		return 6 * time.Hour
	case 0 < self.MemberJoinRetryInterval:
		return self.MemberJoinRetryInterval
	}
	return time.Minute
}

// The longest a generation leaves between two posts of a join that api does not take.
const sidecarMemberAskMaxRetryInterval = time.Hour

// How long until the join is due again: a while after api took it, and sooner after a post it did not take, which each
// further one in a row, missedCount, doubles up to an hour. 0 for now, as where the clock was set back.
func (self *Sidecar) memberAskWait(ask *sidecarMemberAsk, missedCount int) time.Duration {
	taken := ask.SentAtMs != 0 && ask.SentAtMs == ask.TriedAtMs
	interval := self.settings.memberJoinInterval(taken)
	if !taken {
		for ; 0 < missedCount && interval < sidecarMemberAskMaxRetryInterval; missedCount-- {
			interval = min(2*interval, sidecarMemberAskMaxRetryInterval)
		}
	}
	since := self.clock.Now().Sub(time.UnixMilli(ask.TriedAtMs))
	if since < 0 {
		return 0
	}
	return max(0, interval-since)
}

// Sends this device's join again each time it is due, until ctx ends: api takes none of a person who waits for a paid
// seat, and they need not keep a page open until it comes.
func (self *Sidecar) followMemberAsk(ctx context.Context) {
	missedCount, askCount := 0, uint64(0)
	for {
		count, asked := self.memberAsks.Get()
		if count != askCount {
			missedCount, askCount = 0, count
		}
		wait, missed := self.sendDueJoin(ctx, missedCount)
		if missed {
			missedCount++
		}
		var due <-chan time.Time
		if 0 < wait {
			due = ClockAfterAt(self.clock, self.clock.Now().Add(wait))
		}
		select {
		case <-ctx.Done():
			return
		case <-asked:
		case <-due:
		}
	}
}

// Sends this device's join if it is due, missedCount posts in a row not taken, and answers how long until it is due
// again, 0 for never, and whether api did not take it. A join as old as the longest invite goes no more: the device
// that made the invite has erased its secret, and api has dropped the join.
func (self *Sidecar) sendDueJoin(ctx context.Context, missedCount int) (wait time.Duration, missed bool) {
	done, err := self.takeMemberAskTurn(ctx)
	if err != nil {
		return 0, false
	}
	defer done()
	waiting := func() *sidecarMemberAsk {
		ask, err := self.memberAsk()
		if err != nil || ask == nil || DefaultMemberInviteSettings().MaxAge <= self.clock.Now().Sub(time.UnixMilli(ask.AskedAtMs)) {
			return nil
		}
		return ask
	}
	ask := waiting()
	if ask == nil {
		return 0, false
	}
	if wait := self.memberAskWait(ask, missedCount); 0 < wait {
		return wait, false
	}
	if missed = self.resendJoin(ctx) != nil; missed {
		missedCount++
	}
	if ask = waiting(); ask == nil {
		return 0, missed
	}
	// a record that kept no time is due at once, and waits as after a post api did not take
	return max(self.memberAskWait(ask, missedCount), self.settings.memberJoinInterval(false)), missed
}

// Where this device stands with its network's log.
type SidecarJoinState struct {
	// The log let it in, as this device last verified it.
	LetIn bool
	// It asked to be let in with an invite, and the log has not answered.
	Waits bool
	// Its own safety number, which the inviting person compares; empty before it recorded its network's genesis.
	SafetyNumber string
	// It isn't in, since the auth key it came with lets no more devices in.
	KeyRefused bool
}

// This device's own state in its network's log. While it waits, a look sends its join again where that is due
// (SidecarSettings.MemberJoinInterval), so asking often is free. ErrSidecarNoIdentity before enrollment.
func (self *Sidecar) JoinState(ctx context.Context) (*SidecarJoinState, error) {
	if self.currentIdentity() == nil && self.enrolledNetworkId() != nil {
		// an enrollment has just landed, whose identity the run loop's next pass takes up
		if err := self.WaitSettled(ctx); err != nil {
			return nil, err
		}
	}
	ask, err := self.memberAsk()
	if err != nil {
		return nil, err
	}
	state := &SidecarJoinState{}
	if authority, identity := self.authority(), self.currentIdentity(); authority != nil && identity != nil {
		state.LetIn = authority.Admission(identity.SidecarId) != nil
	}
	if state.SafetyNumber, err = self.SafetyNumber(); err != nil && !errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, err
	}
	state.KeyRefused = !state.LetIn && self.authKeyRefused.Load()
	if ask != nil {
		state.Waits = !state.LetIn
		if err := self.lookAtJoin(ctx, state.LetIn); err != nil && ctx.Err() != nil {
			return nil, err
		}
	}
	return state, nil
}

// Sends this device's join if it is due, and forgets it where the log let the device in.
func (self *Sidecar) lookAtJoin(ctx context.Context, letIn bool) error {
	done, err := self.takeMemberAskTurn(ctx)
	if err != nil {
		return err
	}
	defer done()
	// read in the turn: the generation may have sent it meanwhile
	ask, err := self.memberAsk()
	if err != nil || ask == nil || (!letIn && 0 < self.memberAskWait(ask, 0)) {
		return err
	}
	return self.resendJoin(ctx)
}

// This device's join, nil for none, and for one of an identity it no longer has.
func (self *Sidecar) memberAsk() (*sidecarMemberAsk, error) {
	identity, secrets := self.currentIdentity(), self.currentCoreSecrets()
	if identity == nil || secrets == nil {
		return nil, ErrSidecarNoIdentity
	}
	record, err := secrets.Get(sidecarMemberAskRecordName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	ask := &sidecarMemberAsk{}
	if json.Unmarshal(record, ask) != nil || ask.Version != sidecarMemberAskVersion {
		return nil, fmt.Errorf("%w: a join's record", ErrSidecarStoreFailed)
	}
	if ask.NetworkId != identity.NetworkId || ask.SidecarId != identity.SidecarId {
		return nil, nil
	}
	return ask, nil
}
