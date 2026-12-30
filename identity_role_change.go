//go:build !ios_extension && !sidecar_http

// A person's role (DESIGN-UI TM6; DESIGN §7.5's roles, §7.9's AdminSet and MemberAdmit rows, D-CORE-13): what a change
// does is planned at the newest verified state, shown, and signed only while that is still what it does.
//
//	outside    between Member, Auditor and Billing admin: a MemberAdmit, one signature by another Owner's or Admin's
//	           device, or k of them for a person who holds a right that changes the network (config_rights.go)
//	admins     to, from or among Owner, Admin, Network admin and IT admin: an AdminSet, which names every admin again
//	           with this one changed. It takes k of the Owners' and Admins' signatures, the changed person's never
//	           counting. With k over 1 it waits as a proposal RoleChangeTimeout at most, and a later one replaces it
//	           (identity_admin_set_sign.go)
//	owner      making or removing an Owner, and giving or taking Billing admin, takes an Owner's signature too
//	           (config_owner.go). By anybody else it goes as a proposal, however few signatures the network asks, and
//	           waits for the Owner's
//	address    a change that gives the person more is about the person whose address was shown (identity_team_address.go)
//	threshold  a set asks as many signatures as the one before, but never as many as there are Owners and Admins
//	refused    a role the person has, the last Owner's, an admin role for a person with no device of their own let in,
//	           which nobody could let in afterwards by their invite, and Billing admin or Auditor for an admin, who
//	           becomes a Member first. Nor is a role signed, by whoever proposes or cosigns it, that takes a paid seat
//	           where the Team has none free, a *TeamSeatsError (config_member_seats.go)
//
// CosignTeamProposal signs a role change or a removal another admin proposed, by the digest of what was read.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	ErrSidecarRoleMember = errors.New("no such person in the network")
	// The person holds the role already, or it is no role.
	ErrSidecarRoleSame = errors.New("the change changes nothing")
	// Billing admin and Auditor are a MemberAdmit's, and an admin leaves the AdminSet as a Member.
	ErrSidecarRoleStep = errors.New("an admin becomes a member before they take this role")
	// The network would have no Owner, who alone deletes it and sets its identity provider.
	ErrSidecarRoleLastOwner = errors.New("this is the last Owner: make another person Owner first")
	// None of the person's devices is let in and stands.
	ErrSidecarRoleNoDevice = errors.New("the person has no device of their own in the network yet")
	// More signatures than the other Owners and Admins can give.
	ErrSidecarRoleSigners = errors.New("too few other admins could sign the change")
	// In a network without the team_roles feature nothing would wait for the Owner's signature, so nobody else begins it.
	ErrSidecarRoleOwner = errors.New("an Owner has to make this change")
	// No open proposal of that id that this device may sign.
	ErrSidecarTeamProposalUnknown = errors.New("no such change waits for this device's signature")
)

// What a change of a person's role does at the newest verified state.
type SidecarRolePlan struct {
	MemberId Id `json:"member_id"`
	// Every person whose role changes, which is this one.
	Roles []*TeamAccessRoleChange `json:"roles"`
	// The signatures the change takes; over 1 it waits for the other admins.
	Needed int `json:"needed"`
	// An Owner has to sign, and this device's signature is no Owner's.
	NeedsOwner bool `json:"needs_owner,omitempty"`
	// The address that was shown for the person, where the change gives them more; NoAddress where they have none.
	Address   string `json:"address,omitempty"`
	NoAddress bool   `json:"no_address,omitempty"`
	// How many an admin's change or removal takes before and after, where that differs.
	NeededBefore int `json:"needed_before,omitempty"`
	NeededAfter  int `json:"needed_after,omitempty"`
	// The waiting change this one replaces, in hex.
	Replaces string `json:"replaces,omitempty"`
	// The group at the sign-in provider that the role given follows, "" for none: whoever left it loses the role again.
	FollowsGroup string `json:"follows_group,omitempty"`
	// The admin inbox and the Team's record where their keys may go with the role, and the repos that may lose what was
	// moved into them, as PlanRoleChangeWithKeys finds them; none in a plan read from the log alone, which can't tell. No
	// part of Digest: a key that arrives meanwhile makes it no other change.
	Inboxes []*InboxKeysAnswer `json:"inboxes,omitempty"`
	// What refuses a role that takes a paid seat where the Team has none free, nil for every other change. Read and left
	// out of Digest as Inboxes are: a seat that is bought meanwhile makes it no other change.
	Seats *TeamSeatsAnswer `json:"seats,omitempty"`
	// What SignRoleChange takes: SHA-256 of the rest, in hex.
	Digest string `json:"digest"`

	signedType bridge.SignedType
	statement  proto.Message
}

// What signing did.
type SidecarRoleResult struct {
	// The waiting change's id, in hex, where it takes further signatures.
	ProposalId string
	// The entry the statement landed at, nil while Pending.
	Entry *bridge.AuthPin
	// Signed and kept; the post's answer was lost, so the same bytes go again.
	Pending bool
}

// SHA-256 of value's JSON, in hex: the same value gives the same text, since encoding/json writes fields in order.
func teamAccessDigest(value any) string {
	encoded, err := json.Marshal(value)
	if err != nil {
		// the types here hold texts, numbers and ids alone
		panic(fmt.Sprintf("a digest of %T: %s", value, err))
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:])
}

// The statement that gives memberId role at state, every other person as they are, or why none is written.
func configRoleChange(state *ConfigState, memberId Id, role bridge.MemberRole) (bridge.SignedType, proto.Message, error) {
	member := state.Member(memberId)
	if member == nil {
		return 0, nil, ErrSidecarRoleMember
	}
	before := member.GetRole()
	wasAdmin, isAdmin := configRoleInAdminSet(before), configRoleInAdminSet(role)
	switch {
	case before == role || teamAccessRoleName(role) == "":
		return 0, nil, ErrSidecarRoleSame
	case !wasAdmin && !isAdmin:
		return bridge.SignedType_SIGNED_MEMBER_ADMIT, &protocol.MemberAdmit{MemberId: memberId.Bytes(), Role: role}, nil
	case !isAdmin && role != bridge.MemberRole_MEMBER_ROLE_MEMBER:
		return 0, nil, ErrSidecarRoleStep
	}

	roles := map[Id]bridge.MemberRole{}
	for otherId, other := range state.members {
		if configRoleInAdminSet(other.GetRole()) {
			roles[otherId] = other.GetRole()
		}
	}
	delete(roles, memberId)
	if isAdmin {
		roles[memberId] = role
	}
	adminSet := &protocol.AdminSet{}
	lists := map[bridge.MemberRole]*[][]byte{
		bridge.MemberRole_MEMBER_ROLE_OWNER:         &adminSet.Owners,
		bridge.MemberRole_MEMBER_ROLE_ADMIN:         &adminSet.Admins,
		bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN: &adminSet.NetworkAdmins,
		bridge.MemberRole_MEMBER_ROLE_IT_ADMIN:      &adminSet.ItAdmins,
	}
	for otherId, otherRole := range roles {
		*lists[otherRole] = append(*lists[otherRole], otherId.Bytes())
	}
	for _, list := range lists {
		slices.SortFunc(*list, bytes.Compare)
	}
	if len(adminSet.Owners) == 0 {
		return 0, nil, ErrSidecarRoleLastOwner
	}
	// as many signatures as before, one fewer than there are to give them at the most
	if counted := configAdminCount(roles); 2 < counted && state.threshold != 0 {
		adminSet.Threshold = min(state.threshold, uint32(counted-1))
	}
	return bridge.SignedType_SIGNED_ADMIN_SET, adminSet, nil
}

// How many signatures a statement about memberIds takes, that this device proposes or signs alone, and whether it still
// lacks an Owner's. ErrSidecarApprovalAuthority where this device's wouldn't count, ErrSidecarRoleSigners where too few
// others are left, and ErrSidecarRoleOwner where a network without the feature would let it pass without an Owner.
func (self *Sidecar) teamSignatures(state *ConfigState, body proto.Message, memberIds []Id) (needed int, needsOwner bool, err error) {
	identity := self.currentIdentity()
	if identity == nil {
		return 0, false, ErrSidecarActNoAuthority
	}
	timeMs := max(state.TimeMs(), self.statementTime().UnixMilli())
	signers := []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: identity.SidecarId}}
	if !state.approvalCapable(identity.SidecarId) || len(state.countedAt(signers, ConfigTargets{MemberIds: memberIds}, timeMs)) == 0 {
		return 0, false, ErrSidecarApprovalAuthority
	}
	needed, counted := state.Threshold()
	for _, memberId := range memberIds {
		if configAdminSignerRole(state.Member(memberId).GetRole()) {
			counted -= 1
		}
	}
	if needsOwner = state.needsOwnerBeside(body, identity.SidecarId, memberIds, timeMs); needsOwner {
		if needed == 1 && !state.AuthFeatureOn(AuthFeatureTeamRoles) {
			return 0, false, ErrSidecarRoleOwner
		}
		needed = max(needed, 2)
	}
	if counted < needed || needsOwner && !state.ownerLeft(memberIds, timeMs) {
		return 0, needsOwner, ErrSidecarRoleSigners
	}
	return needed, needsOwner, nil
}

// Plans giving memberId role, to show before SignRoleChange signs it. address is the one that was shown for the person,
// empty where the server's list has none. Signs nothing. ErrSidecarApprovalAuthority where this device's signature would
// not count, as on its own member's role; ErrSidecarAddressDiffers; the file header's refusals otherwise.
func (self *Sidecar) PlanRoleChange(memberId Id, role bridge.MemberRole, address string) (*SidecarRolePlan, error) {
	return self.planRoleChange(memberId, role, map[Id]string{memberId: address})
}

// PlanRoleChange's plan with what the change takes along (config_inbox_keys.go), having waited a moment for the keys on
// their way to this device, and with the paid seat it lacks.
func (self *Sidecar) PlanRoleChangeWithKeys(ctx context.Context, memberId Id, role bridge.MemberRole, address string) (*SidecarRolePlan, error) {
	return self.planRoleChangeWithKeys(ctx, memberId, role, map[Id]string{memberId: address})
}

// A role change's plan together with the mailboxes whose keys the member would lose by it.
func (self *Sidecar) planRoleChangeWithKeys(ctx context.Context, memberId Id, role bridge.MemberRole, addresses map[Id]string) (*SidecarRolePlan, error) {
	plan, err := self.planRoleChange(memberId, role, addresses)
	if err != nil {
		return nil, err
	}
	inboxes, err := self.roleKeysLost(ctx, memberId, role)
	if err != nil {
		return nil, err
	}
	plan.Inboxes = InboxKeysAnswersOf(inboxes)
	refusal, err := self.roleSeatsRefusal(ctx, memberId, role)
	if err != nil {
		return nil, err
	}
	plan.Seats = TeamSeatsAnswerOf(refusal)
	return plan, nil
}

// What refuses the member's role for want of a paid seat at the newest state, nil for nothing.
func (self *Sidecar) roleSeatsRefusal(ctx context.Context, memberId Id, role bridge.MemberRole) (*QuotaRefusal, error) {
	state, err := self.memberRevokeState()
	if err != nil {
		return nil, err
	}
	move, err := roleChangeMove(state, memberId, role)
	if err != nil {
		return nil, err
	}
	return self.teamSeatsRefusal(ctx, []MemberRoleMove{move}), nil
}

// Whether the change waits until the keys are here or the person says to lose them.
func (self *SidecarRolePlan) Held() bool {
	return slices.ContainsFunc(self.Inboxes, func(inbox *InboxKeysAnswer) bool { return inbox.Holds })
}

// The change of the member's role as one move, at state.
func roleChangeMove(state *ConfigState, memberId Id, role bridge.MemberRole) (MemberRoleMove, error) {
	member := state.Member(memberId)
	if member == nil {
		return MemberRoleMove{}, ErrSidecarRoleMember
	}
	return MemberRoleMove{MemberId: memberId, Role: member.GetRole(), NewRole: role}, nil
}

// The admin inbox and the Team's record whose keys may go with the role, having waited a moment for those on their way to
// this device, then the repos that may lose what the member's devices moved into them.
func (self *Sidecar) roleKeysLost(ctx context.Context, memberId Id, role bridge.MemberRole) ([]*InboxKeys, error) {
	state, err := self.memberRevokeState()
	if err != nil {
		return nil, err
	}
	identity := self.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	move, err := roleChangeMove(state, memberId, role)
	if err != nil {
		return nil, err
	}
	var inboxes []*InboxKeys
	if losing := state.inboxesLosingRoles(identity.SidecarId, move); len(losing) != 0 {
		if inboxes, err = self.inboxKeysLost(ctx, losing, self.inboxKeyWait()); err != nil {
			return nil, err
		}
	}
	moved, err := self.movedReposAfter(ctx, state, state.movedRoleChange(move))
	if err != nil {
		return nil, err
	}
	return append(inboxes, moved...), nil
}

// Holds a change of a role that would lose what roleKeysLost names, an *InboxKeysError, unless the person said to lose it,
// and has this device sign for what the member's devices moved in while these still stand (sidecar_moved_again.go).
func (self *Sidecar) holdRoleChange(ctx context.Context, memberId Id, role bridge.MemberRole, loseInboxes bool) error {
	if !loseInboxes {
		inboxes, err := self.roleKeysLost(ctx, memberId, role)
		if err != nil {
			return err
		}
		if err := inboxKeysHold(inboxes); err != nil {
			return err
		}
	}
	state, err := self.memberRevokeState()
	if err != nil {
		return err
	}
	move, err := roleChangeMove(state, memberId, role)
	if err != nil {
		return err
	}
	if err := self.signMovedAgainBefore(ctx, state, state.movedRoleChange(move)); err != nil && !loseInboxes {
		return err
	}
	return nil
}

// What the change of the member's role does, for the person to see before they say yes.
func (self *Sidecar) planRoleChange(memberId Id, role bridge.MemberRole, addresses map[Id]string) (*SidecarRolePlan, error) {
	state, err := self.memberRevokeState()
	if err != nil {
		return nil, err
	}
	authority, identity := self.authority(), self.currentIdentity()
	if authority == nil || identity == nil {
		return nil, ErrSidecarActNoAuthority
	}
	if _, capable := self.approvalCapableAdmission(authority); !capable {
		return nil, ErrSidecarApprovalAuthority
	}
	signedType, body, err := configRoleChange(state, memberId, role)
	if err != nil {
		return nil, err
	}
	plan := &SidecarRolePlan{
		MemberId: memberId, Needed: 1, signedType: signedType, statement: body,
		Roles: []*TeamAccessRoleChange{{MemberId: memberId, Before: teamAccessRoleName(state.Member(memberId).GetRole()), After: teamAccessRoleName(role)}},
	}
	plan.FollowsGroup = self.followedGroupShown(state, ConfigFollowRole{BuiltIn: role})
	nowMs := self.statementTime().UnixMilli()
	if configRoleGivesMore(state.Member(memberId).GetRole(), role) {
		checked, err := self.checkTeamAddresses([]Id{memberId}, addresses)
		if err != nil {
			return nil, err
		}
		plan.Address, plan.NoAddress = checked[memberId], checked[memberId] == ""
	}
	if signedType == bridge.SignedType_SIGNED_MEMBER_ADMIT {
		signing := self.memberAdmitSigning(authority, memberId, role)
		switch {
		case signing.Counts && signing.SignaturesNeeded <= 1:
		case signing.Counts || state.needsOwnerBeside(body, identity.SidecarId, []Id{memberId}, max(state.TimeMs(), nowMs)):
			if plan.Needed, plan.NeedsOwner, err = self.teamSignatures(state, body, []Id{memberId}); err != nil {
				return nil, err
			}
		default:
			return nil, ErrSidecarApprovalAuthority
		}
		plan.Digest = teamAccessDigest(plan)
		return plan, nil
	}

	adminSet := body.(*protocol.AdminSet)
	roles, err := configAdminSetRoles(adminSet)
	if err != nil {
		return nil, err
	}
	if configRoleInAdminSet(role) && (!self.memberHasDevice(authority, memberId) || len(state.deviceless(body, max(state.TimeMs(), nowMs))) != 0) {
		return nil, ErrSidecarRoleNoDevice
	}
	if plan.Needed, plan.NeedsOwner, err = self.teamSignatures(state, body, []Id{memberId}); err != nil {
		return nil, err
	}
	needed, _ := state.Threshold()
	if after := configAdminSetThreshold(configAdminCount(roles), adminSet.GetThreshold()); after != needed {
		plan.NeededBefore, plan.NeededAfter = needed, after
	}
	for _, proposal := range state.proposals {
		if proposal.statement.signedType == bridge.SignedType_SIGNED_ADMIN_SET && proposal.open(max(state.TimeMs(), nowMs)) &&
			!configAdminSetSuperseded(state, proposal, nowMs) {
			plan.Replaces = hex.EncodeToString(proposal.id[:])
		}
	}
	plan.Digest = teamAccessDigest(plan)
	return plan, nil
}

// Whether a device of the member's own stands that can confirm another.
func (self *Sidecar) memberHasDevice(authority SidecarAuthority, memberId Id) bool {
	return slices.ContainsFunc(authority.MemberDevices(memberId), func(device *AclSidecar) bool {
		deviceId, err := IdFromBytes(device.Row.GetSidecarId())
		return err == nil && device.Row.GetRevokedAt() == 0 && device.Row.GetParkedAt() == 0 && authority.Consented(deviceId, memberId)
	})
}

// Signs the change digest names, which PlanRoleChange answered for the same address and the person read:
// ErrSidecarApprovalChanged, with nothing signed, where the newest state would make it another by the time of the first
// signature. ErrSidecarActPresence where the log asks a presence check and check is nil. A change that would lose the
// admin inbox's or the Team record's keys, or what was moved into a repo, is an *InboxKeysError, nothing signed:
// SignRoleChangeWith signs it all the same. One that takes a paid seat where none is free is a *TeamSeatsError, whatever
// the person says.
func (self *Sidecar) SignRoleChange(ctx context.Context, memberId Id, role bridge.MemberRole, address string, digest string, origin SidecarActOrigin,
	check SidecarPresenceCheck) (*SidecarRoleResult, error) {
	return self.SignRoleChangeWith(ctx, &SidecarRoleChangeArgs{MemberId: memberId, Role: role, Address: address, Digest: digest, Origin: origin, Check: check})
}

// One change of a person's role as a person confirmed it.
type SidecarRoleChangeArgs struct {
	MemberId Id
	Role     bridge.MemberRole
	// The address that was shown for the person, empty where the server's list has none.
	Address string
	// The plan that the person read.
	Digest string
	Origin SidecarActOrigin
	// Runs the presence check that the log asks for, nil for none.
	Check SidecarPresenceCheck
	// The person read that the admin inbox or the Team's record may lose its keys, and which repos what was moved into
	// them, and changes the role all the same.
	LoseInboxes bool
}

// SignRoleChange's act on args.
func (self *Sidecar) SignRoleChangeWith(ctx context.Context, args *SidecarRoleChangeArgs) (*SidecarRoleResult, error) {
	if args == nil {
		return nil, ErrSidecarActMode
	}
	return self.signRoleChange(ctx, args.MemberId, args.Role, map[Id]string{args.MemberId: args.Address}, args.Digest, args.LoseInboxes, args.Origin, args.Check)
}

// Signs the change that was shown, which digest names, after the person's own check.
func (self *Sidecar) signRoleChange(ctx context.Context, memberId Id, role bridge.MemberRole, addresses map[Id]string, digest string, loseInboxes bool, origin SidecarActOrigin,
	check SidecarPresenceCheck) (*SidecarRoleResult, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActMode
	}
	shown := func() (*SidecarRolePlan, error) {
		plan, err := self.planRoleChange(memberId, role, addresses)
		if err == nil && plan.Digest != digest {
			err = ErrSidecarApprovalChanged
		}
		return plan, err
	}
	seated := func() error {
		refusal, err := self.roleSeatsRefusal(ctx, memberId, role)
		if err == nil && refusal != nil {
			err = &TeamSeatsError{Refusal: refusal}
		}
		return err
	}
	plan, err := shown()
	if err != nil {
		return nil, err
	}
	if err := seated(); err != nil {
		return nil, err
	}
	if err := self.holdRoleChange(ctx, memberId, role, loseInboxes); err != nil {
		return nil, err
	}
	act, err := self.newAct(origin)
	if err != nil {
		return nil, err
	}
	act.lifetime = self.settings.RoleChangeTimeout
	if loseInboxes && self.asksInBrowser() {
		// a page's word is no proof that they take the loss, so the key origin's sheet names it, or nothing is signed
		inboxes, err := self.roleKeysLost(ctx, memberId, role)
		if err != nil {
			return nil, err
		}
		act.losses = inboxKeysHeld(inboxes)
	}
	act.ready = func() error {
		if _, err := shown(); err != nil {
			return err
		}
		// a seat that was free as the person read the plan may be taken by now
		return seated()
	}
	if 1 < plan.Needed {
		err = act.addProposal(plan.signedType, plan.statement, nil)
	} else {
		err = act.Add(plan.signedType, plan.statement)
	}
	if err != nil {
		return nil, err
	}
	if !act.saysLosses() {
		return nil, fmt.Errorf("%w: the sheet can't say which", inboxKeysHold(act.losses))
	}
	return self.runRoleAct(ctx, act, check)
}

// Runs an act that changes who may do what in the network. The log asks a presence check for most of them, of a device
// with a live presence key alone. In a browser the person's key confirms every one (owner decision 1316): where the log
// asks nothing, it confirms the act's own countersigned bytes before anything is signed, and a browser without a key
// signs nothing. One act alone isn't run here and asks nobody: what takes a role from somebody who left the group that it
// follows (signRoleLeave; owner decision 1660).
func (self *Sidecar) runRoleAct(ctx context.Context, act *sidecarAct, check SidecarPresenceCheck) (*SidecarRoleResult, error) {
	if err := act.confirmTeam(ctx, check); err != nil {
		return nil, err
	}
	result := &SidecarRoleResult{ProposalId: hex.EncodeToString(act.proposalId(0))}
	pins, err := act.Run(ctx, check)
	if errors.Is(err, ErrSidecarActPending) {
		result.Pending = true
		return result, nil
	}
	if refusal := TeamSeatsRefusalOf(err); refusal != nil {
		// api's own, in the words of this device's
		return nil, &TeamSeatsError{Refusal: refusal}
	}
	if err != nil {
		return nil, err
	}
	if 0 < len(pins) {
		result.Entry = pins[0]
	}
	return result, nil
}

// Whether the act may run with check: ErrSidecarActPresence where the log asks for a presence check and there is none. In
// a browser an act that the log asks none for is confirmed here, by the lines of what it does.
func (self *sidecarAct) confirmTeam(ctx context.Context, check SidecarPresenceCheck) error {
	countersigned, covered, err := self.CountersignedBytes()
	switch {
	case err != nil:
		return err
	case !covered:
		return self.sidecar.confirmTeamAct(ctx, countersigned, self.facts)
	case check == nil:
		return ErrSidecarActPresence
	}
	return nil
}

// Has the person's presence key confirm an act's countersigned bytes where a browser runs this. ErrSidecarActPresence for
// every answer but their yes. facts makes the lines of what the act does.
func (self *Sidecar) confirmTeamAct(ctx context.Context, countersigned []byte, facts func() []*ApprovalLine) error {
	saving := &harnessSaving{save: HarnessSaveTeamChange, content: countersigned}
	gate, err := self.openHarnessSave(saving)
	if err != nil || !gate.waits(nil) {
		return err
	}
	saving.facts = facts()
	// the act is the network's, which every question names, and in no vault
	return gate.confirm(ctx, Id{})
}

// The changes of people that wait for signatures, as TeamAccess lists them: roles, admissions, removals, the rights of
// the network's own roles and the group that a role follows, a person's recovery code, and the admission of a member's enclave.
func (self *Sidecar) teamProposal(proposalId string) (*TeamAccessProposal, error) {
	access, err := self.TeamAccess()
	if err != nil {
		return nil, err
	}
	for _, proposal := range access.Proposals {
		if proposal.ProposalId != proposalId {
			continue
		}
		switch proposal.Change {
		case TeamAccessChangeRoles, TeamAccessChangeMemberAdmit, TeamAccessChangeMemberRemove, TeamAccessChangeRoleRights, TeamAccessChangeRoleFollow,
			TeamAccessChangeRecoveryCode, TeamAccessChangeEnclaveAdmit:
			return proposal, nil
		}
	}
	return nil, ErrSidecarTeamProposalUnknown
}

// Signs the waiting change of people proposalId names, whose digest TeamAccess answered and the person read. A device's
// admission and its revocation have paths of their own (DecideApproval, CosignRevokeProposal), which show what those
// need. addresses has the one that was shown for each person whom the change gives more, as PlanRoleChange takes one.
// ErrSidecarApprovalChanged where the change would do something else now; the reasons of identity_admin_set_sign.go;
// ErrSidecarRoleNoDevice where somebody it makes an Owner or gives a right has no device of their own;
// ErrSidecarRoleOwner where it would pass without an Owner's signature; a *TeamSeatsError where it takes a paid seat and
// none is free; and ErrSidecarTeamProposalUnknown where the signature would not count. An enclave's admission goes by
// CosignEnclaveAdmitProposal's own act and refusals.
func (self *Sidecar) CosignTeamProposal(ctx context.Context, proposalId string, addresses map[Id]string, digest string, origin SidecarActOrigin,
	check SidecarPresenceCheck) (*SidecarRoleResult, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActMode
	}
	shown := func() (*TeamAccessProposal, error) {
		proposal, err := self.teamProposal(proposalId)
		switch {
		case err != nil:
			return nil, err
		case proposal.Superseded:
			return nil, ErrSidecarRoleSuperseded
		case proposal.Locking:
			return nil, ErrSidecarRoleThreshold
		case proposal.NoDevice:
			return nil, ErrSidecarRoleNoDevice
		case proposal.OwnerFirst:
			return nil, ErrSidecarRoleOwner
		case !proposal.MaySign:
			return nil, ErrSidecarTeamProposalUnknown
		case proposal.Digest != digest:
			return nil, ErrSidecarApprovalChanged
		}
		if _, err := self.checkTeamAddresses(proposal.Gaining, addresses); err != nil {
			return nil, err
		}
		return proposal, nil
	}
	proposal, err := shown()
	if err != nil {
		return nil, err
	}
	idBytes, err := hex.DecodeString(proposalId)
	if err != nil {
		return nil, ErrSidecarTeamProposalUnknown
	}
	seated := func() error {
		state, err := self.memberRevokeState()
		if err != nil {
			return err
		}
		moves, err := state.ProposalRoleMoves(idBytes)
		if err != nil {
			return err
		}
		if refusal := self.teamSeatsRefusal(ctx, moves); refusal != nil {
			return &TeamSeatsError{Refusal: refusal}
		}
		return nil
	}
	if err := seated(); err != nil {
		return nil, err
	}
	ready := func() error {
		if _, err := shown(); err != nil {
			return err
		}
		return seated()
	}
	if proposal.Change == TeamAccessChangeEnclaveAdmit {
		return self.cosignEnclaveAdmit(ctx, idBytes, origin, check, ready)
	}
	act, err := self.newAct(origin)
	if err != nil {
		return nil, err
	}
	act.ready = ready
	if err := act.Add(bridge.SignedType_SIGNED_AUTHORITY_COSIGN, &protocol.AuthorityCosign{ProposalId: idBytes}); err != nil {
		return nil, err
	}
	if proposal.Change == TeamAccessChangeMemberRemove && proposal.MemberId != nil {
		// whichever signature completes the removal, this device commits what follows from it as the proposer's does.
		// Watched before the post: the entry may be applied here before the post answers
		self.watchMemberRevoke(act.authority, *proposal.MemberId, idBytes, proposal.NotAfterMs)
	}
	return self.runRoleAct(ctx, act, check)
}
