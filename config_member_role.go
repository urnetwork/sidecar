// A member's role change (§7.5's roles; §7.9's AdminSet and MemberAdmit rows; D-CORE-13), the person's act on an Owner's
// or Admin's device:
//
//	plan    MemberRolePlan reads, at one verified state, what gives the member the role: a MemberAdmit for billing_admin,
//	        auditor or member, an AdminSet for the other four, and how many admins sign it. A change that touches the
//	        AdminSet, into it, out of it or within it, is an authority statement, k of n, in which the member it changes
//	        never counts. It refuses what no signature here could finish: a member's own role, the last Owner's, one with
//	        too few other Owners and Admins to sign it, and a second AdminSet change while one waits, since each AdminSet
//	        names all four lists and the later one would undo the earlier
//	sign    ChangeMemberRole, on a person's confirmation alone: the statement, or at k > 1 its AuthorityProposal, which
//	        other admins' devices cosign (config_member_cosign.go), through CORE's sidecarAct, so each is kept before it
//	        is posted; under the presence check wherever §7.9's presence row covers it. The plan is read once more after
//	        that check, from the log read to its end: where another change to the admins landed that the person was not
//	        shown, nothing is signed, since this AdminSet's lists would undo that one
//	again   an AdminSet whose post got no answer goes again for as long as it can land, days where the device was off, so
//	        it goes only while the admins stand as they did when it was signed (recheckAdminSet); else it is dropped and
//	        its person told, as of one the network refused. So does a cosign of one, which may complete it
//	inbox   a role that ends the member's reading of the admin inbox or of the Team's record may take its keys along, as
//	        a removal may: the plan waits a moment for them on this device, and the change is held while they are not
//	        here, unless the person read that and changes the role all the same (config_inbox_keys.go)
//	moved   a role by which alone the member's devices administer a merged repo takes their word for what was moved into
//	        it along: this device signs for that before the change, which is held as above where nobody could
//	        (sidecar_moved_again.go)
//	seats   a role that takes one of the Team's paid seats, where the member's old one took none, needs a free one: the
//	        plan names the refusal, and the change is not signed (config_member_seats.go)
//	who     an Owner's or Admin's standing device changes the roles outside the AdminSet. Who is in the AdminSet is the
//	        Owner's to start (§7.5's table), and any Owner's or Admin's device may cosign it, as every verifier counts them
//
// The server learns a role from the log alone: it mirrors each into network_member as the entry lands, and has no route
// that sets one. Nothing here is reached from MCP or a hook.
//
// On every leg: root Id, no connect type.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Why a role is not changed, in words for the person.
var (
	ErrMemberRoleUnknown = errors.New("a role is one of owner, admin, network_admin, it_admin, billing_admin, auditor and member")
	ErrMemberRoleSame    = errors.New("the member has that role already")
	// The signer is no Owner or Admin, or its device may not sign for them.
	ErrMemberRoleSigner = errors.New("only an Owner's or Admin's device changes a role")
	ErrMemberRoleOwner  = errors.New("only an Owner changes who is an Owner, Admin, Network admin or IT admin")
	ErrMemberRoleSelf   = errors.New("nobody changes their own role: another Owner or Admin does")
	// Owner decision 329's rule for an account, held here for a role.
	ErrMemberRoleLastOwner = errors.New("the team's last Owner stays one: make another member Owner first")
	ErrMemberRoleSigners   = errors.New("too few other Owners and Admins to sign this change")
	ErrMemberRolePending   = errors.New("another change to the team's admins waits for signatures: it lands or expires first")
	// Another change landed between the plan and the signature, while the person took the presence check.
	ErrMemberRoleChanged = errors.New("the team's admins changed meanwhile: read the change again")
	// The admins may have changed since what this device holds of the log, and it can't tell.
	ErrMemberRoleBehind = errors.New("this device could not read the team's log to its end, so it can't tell whether the admins changed: try again")
)

// The role word names, as api and the plans spell it: owner, admin, network_admin, it_admin, billing_admin, auditor or
// member, false for anything else.
func ParseMemberRole(word string) (bridge.MemberRole, bool) {
	role := bridge.MemberRole(bridge.MemberRole_value["MEMBER_ROLE_"+strings.ToUpper(word)])
	return role, role != bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED && word == strings.ToLower(word)
}

// What a role change does, at one state.
type MemberRolePlan struct {
	// The state the plan was read at.
	Pin      *bridge.AuthPin
	MemberId Id
	// The role the state signs, and the one the change signs.
	Role    bridge.MemberRole
	NewRole bridge.MemberRole
	// Either role is one of the AdminSet's four: the change is an authority statement.
	AdminSet bool
	// The distinct counted members it needs: k of the AdminSet's n where AdminSet, else one Owner's or Admin's device.
	// More than one goes as an AuthorityProposal its cosigns complete.
	Signatures int
	// The Owners and Admins the change leaves, and how many of them sign an authority statement from then on.
	AdminCount     int
	AdminThreshold int
	// The admin inbox and the Team's record where their keys may go with the role, and the repos that would lose what was
	// moved into them, as PlanMemberRole finds them; nil in a plan read from the log alone, which can't tell.
	Inboxes []*InboxKeys
	// The refusal of a role that takes a paid seat where the Team has none free, as api counted them for PlanMemberRole;
	// nil where the change needs none, or api gave no count.
	Seats      *QuotaRefusal
	signedType bridge.SignedType
	statement  proto.Message
}

// The *TeamSeatsError that refuses the change or the *InboxKeysError that holds it, nil when it goes on.
func (self *MemberRolePlan) Held() error {
	if self.Seats != nil {
		return &TeamSeatsError{Refusal: self.Seats}
	}
	return inboxKeysHold(self.Inboxes)
}

// What ChangeMemberRole did.
type MemberRoleChange struct {
	// The plan as signed, re-read at the newest state.
	Plan *MemberRolePlan
	// The change's entry; nil while a proposal pends or a post's answer is lost.
	Entry *bridge.AuthPin
	// §7.9's 32-byte proposal_id while k > 1 pends.
	ProposalId []byte
	// The statement is signed and kept, and its post's answer was lost: it goes again with the same bytes.
	Pending bool
}

// One member's role change as a person confirmed it.
type MemberRoleArgs struct {
	MemberId Id
	Role     bridge.MemberRole
	Origin   SidecarActOrigin
	// Runs the presence check the log asks for, nil for none.
	Check SidecarPresenceCheck
	// The person read that the admin inbox or the Team's record may lose its keys, and which repos what was moved into
	// them, and changes the role all the same.
	LoseInboxes bool
}

// The member a device signs a member's admission, role or removal for: an Owner or Admin whose untagged device stands and
// who agreed to it.
func (self *ConfigState) memberAdminOf(sidecarId Id) (memberId Id, role bridge.MemberRole, ok bool) {
	memberId, ok = self.countedMember(ConfigSigner{Kind: ConfigSignerSidecar, SidecarId: sidecarId}, ConfigTargets{}, self.timeMs)
	return memberId, self.members[memberId].GetRole(), ok && self.approvalCapable(sidecarId)
}

// The plan of giving memberId role, signed by signerId's device, at this state.
func (self *ConfigState) MemberRolePlan(signerId Id, memberId Id, role bridge.MemberRole) (*MemberRolePlan, error) {
	member := self.members[memberId]
	if member == nil {
		return nil, ErrMemberPlanNoMember
	}
	if _, known := bridge.MemberRole_name[int32(role)]; !known || role == bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED {
		return nil, ErrMemberRoleUnknown
	}
	signerMemberId, signerRole, ok := self.memberAdminOf(signerId)
	if !ok {
		return nil, ErrMemberRoleSigner
	}
	plan := &MemberRolePlan{
		Pin: self.Pin(), MemberId: memberId, Role: member.GetRole(), NewRole: role, Signatures: 1,
		AdminSet: configRoleInAdminSet(member.GetRole()) || configRoleInAdminSet(role),
	}
	if plan.Role == plan.NewRole {
		return nil, ErrMemberRoleSame
	}
	if signerMemberId == memberId {
		return nil, ErrMemberRoleSelf
	}
	if plan.AdminSet && signerRole != bridge.MemberRole_MEMBER_ROLE_OWNER {
		return nil, ErrMemberRoleOwner
	}
	adminSet := &protocol.AdminSet{}
	others := 0
	for _, id := range self.MemberIds() {
		listed := self.members[id].GetRole()
		if id == memberId {
			listed = role
		} else if configRoleAdmitsMembers(listed) {
			others += 1
		}
		switch listed {
		case bridge.MemberRole_MEMBER_ROLE_OWNER:
			adminSet.Owners = append(adminSet.Owners, id.Bytes())
		case bridge.MemberRole_MEMBER_ROLE_ADMIN:
			adminSet.Admins = append(adminSet.Admins, id.Bytes())
		case bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN:
			adminSet.NetworkAdmins = append(adminSet.NetworkAdmins, id.Bytes())
		case bridge.MemberRole_MEMBER_ROLE_IT_ADMIN:
			adminSet.ItAdmins = append(adminSet.ItAdmins, id.Bytes())
		}
	}
	plan.AdminCount = len(adminSet.Owners) + len(adminSet.Admins)
	if len(adminSet.Owners) == 0 {
		return nil, ErrMemberRoleLastOwner
	}
	// a threshold set by hand stands while enough admins are left for it, else the default does (configCheckAdminSet)
	if 2 < plan.AdminCount && 2 <= self.threshold && int(self.threshold) <= plan.AdminCount {
		adminSet.Threshold = self.threshold
	}
	plan.AdminThreshold = configThreshold(plan.AdminCount, adminSet.Threshold)
	if plan.AdminSet {
		plan.Signatures, _ = self.Threshold()
		if others < plan.Signatures {
			return nil, ErrMemberRoleSigners
		}
		if self.adminSetChangePending() {
			return nil, ErrMemberRolePending
		}
	}
	if configRoleInAdminSet(role) {
		plan.signedType, plan.statement = bridge.SignedType_SIGNED_ADMIN_SET, adminSet
	} else {
		plan.signedType, plan.statement = bridge.SignedType_SIGNED_MEMBER_ADMIT, &protocol.MemberAdmit{MemberId: memberId.Bytes(), Role: role}
	}
	return plan, nil
}

// Whether other's AdminSet is this state's: the same members in its four roles, under the same threshold.
func (self *ConfigState) sameAdminSet(other *ConfigState) bool {
	roles := func(state *ConfigState) map[Id]bridge.MemberRole {
		roles := map[Id]bridge.MemberRole{}
		for memberId, member := range state.members {
			if configRoleInAdminSet(member.GetRole()) {
				roles[memberId] = member.GetRole()
			}
		}
		return roles
	}
	return self.threshold == other.threshold && maps.Equal(roles(self), roles(other))
}

// Whether the proposal of that id is open here and proposes an AdminSet, and whether this state holds the proposal at all.
func (self *ConfigState) proposesAdminSet(proposalId []byte) (adminSet bool, held bool) {
	if len(proposalId) != sha256.Size {
		return false, false
	}
	proposal := self.proposals[[sha256.Size]byte(proposalId)]
	if proposal == nil {
		return false, false
	}
	return proposal.open(self.timeMs) && proposal.statement.signedType == bridge.SignedType_SIGNED_ADMIN_SET, true
}

// Whether a proposal that changes who is in the AdminSet is open at this state.
func (self *ConfigState) adminSetChangePending() bool {
	for _, proposal := range self.proposals {
		if !proposal.open(self.timeMs) {
			continue
		}
		switch proposal.statement.signedType {
		case bridge.SignedType_SIGNED_ADMIN_SET, bridge.SignedType_SIGNED_MEMBER_ADMIT, bridge.SignedType_SIGNED_MEMBER_REVOKE:
			return true
		}
	}
	return false
}

// The verified state at the log's end: another admin's change may be in the log and not here yet, as on a device no push
// reaches. ErrMemberRoleBehind where the end can't be read. An authority that follows no log answers the state it holds.
func (self *Sidecar) newestMemberState(ctx context.Context) (*ConfigState, error) {
	follower, ok := self.authority().(interface {
		newestState(ctx context.Context) (*ConfigState, error)
	})
	if !ok {
		return self.memberRevokeState()
	}
	state, err := follower.newestState(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMemberRoleBehind, err)
	}
	return state, nil
}

// Refuses a kept change of the AdminSet, itself, as the proposal it went as or as a cosign of another's, once another
// change to the admins landed after it was signed: it carries the whole set, so it would undo what its person was never
// shown. One the log holds already goes on, for its entry, and so does a cosign of a proposal that is open no more, which
// the log judges. An error but ErrSidecarActRefused leaves it kept, unjudged.
func (self *Sidecar) recheckAdminSet(ctx context.Context, pending *sidecarPendingStatement) error {
	adminSet, cosign := pending.adminSet(), pending.cosign()
	if adminSet == nil && cosign == nil {
		return nil
	}
	at := adminSet.GetHeader().GetAt()
	if cosign != nil {
		at = cosign.GetHeader().GetAt()
		// this device had read the proposal as it signed: the cosign of any other change, a device's revocation above
		// all, waits for no read of the log
		if held, err := self.memberRevokeState(); err == nil {
			if proposed, known := held.proposesAdminSet(cosign.GetProposalId()); known && !proposed {
				return nil
			}
		}
	}
	state, err := self.newestMemberState(ctx)
	if err != nil {
		return err
	}
	id, err := pending.id()
	if err != nil {
		return err
	}
	statementId, err := hex.DecodeString(id)
	if err != nil {
		return err
	}
	if _, landed := state.ringFind(state.n+1, [sha256.Size]byte(statementId)); landed {
		return nil
	}
	if cosign != nil {
		if proposed, _ := state.proposesAdminSet(cosign.GetProposalId()); !proposed {
			return nil
		}
	}
	signedAt, err := state.StateAt(at)
	if errors.Is(err, ErrConfigPinAhead) {
		return fmt.Errorf("%w: %w", ErrMemberRoleBehind, err)
	}
	if err != nil {
		// signed at a state this device no longer keeps: whether the admins changed since can't be told
		return fmt.Errorf("%w: %w: %w", ErrSidecarActRefused, ErrMemberRoleChanged, err)
	}
	if !signedAt.sameAdminSet(state) {
		return fmt.Errorf("%w: %w", ErrSidecarActRefused, ErrMemberRoleChanged)
	}
	return nil
}

// The plan of a role change at the newest verified state, for a person to read before confirming it, having waited a
// moment for the keys of the admin inbox and of the Team's record where the member stops reading them. Held names what
// holds the change: these, and each repo that would lose what was moved into it. Signs nothing.
func (self *Sidecar) PlanMemberRole(ctx context.Context, memberId Id, role bridge.MemberRole) (*MemberRolePlan, error) {
	return self.planMemberRole(ctx, memberId, role, true)
}

// The plan at the newest verified state, with the Team's seats where the new role takes one. lookForKeys has it wait a
// moment for the keys of the admin inbox and of the Team's record where the member stops reading them, and look at the
// merged repos the member's devices administer by the role alone, unless the change is refused for want of a seat.
func (self *Sidecar) planMemberRole(ctx context.Context, memberId Id, role bridge.MemberRole, lookForKeys bool) (*MemberRolePlan, error) {
	state, err := self.memberRevokeState()
	if err != nil {
		return nil, err
	}
	identity := self.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	plan, err := state.MemberRolePlan(identity.SidecarId, memberId, role)
	if err != nil {
		return nil, err
	}
	plan.Seats = self.teamSeatsRefusal(ctx, []MemberRoleMove{plan.move()})
	if plan.Seats != nil || !lookForKeys {
		return plan, nil
	}
	if inboxes := state.inboxesLosingRoles(identity.SidecarId, plan.move()); len(inboxes) != 0 {
		plan.Inboxes, err = self.inboxKeysLost(ctx, inboxes, self.inboxKeyWait())
		if err != nil {
			return nil, err
		}
	}
	moved, err := self.movedReposAfter(ctx, state, state.movedRoleChange(plan.move()))
	if err != nil {
		return nil, err
	}
	plan.Inboxes = append(plan.Inboxes, moved...)
	return plan, nil
}

// The change as one move.
func (self *MemberRolePlan) move() MemberRoleMove {
	return MemberRoleMove{MemberId: self.MemberId, Role: self.Role, NewRole: self.NewRole}
}

// Signs and posts a member's role change as the person confirmed it, re-planned at the newest verified state. Refused
// through MCP, a hook or an unconfirmed call (D-CORE-13); a covered act with no presence check is ErrSidecarActPresence,
// nothing signed, and one that would lose the admin inbox's or the Team record's keys, or what was moved into a repo, is
// an *InboxKeysError, unless args says to lose them. A role that takes a paid seat where none is free is a
// *TeamSeatsError, whatever args says. ErrMemberRoleChanged means the admins changed since what the person
// was shown and ErrMemberRoleBehind that this device can't tell, nothing signed, and ErrSidecarActPending that it is
// signed and its post goes again.
func (self *Sidecar) ChangeMemberRole(ctx context.Context, args *MemberRoleArgs) (*MemberRoleChange, error) {
	if args == nil || args.Origin != SidecarActConfirmed {
		return nil, ErrSidecarActMode
	}
	plan, err := self.planMemberRole(ctx, args.MemberId, args.Role, !args.LoseInboxes)
	if err != nil {
		return nil, err
	}
	if err := plan.Held(); err != nil {
		return nil, err
	}
	// what the member's devices stand for by the old role alone is signed for while they still do (sidecar_moved_again.go)
	if state, err := self.memberRevokeState(); err != nil {
		return nil, err
	} else if err := self.signMovedAgainBefore(ctx, state, state.movedRoleChange(plan.move())); err != nil && !args.LoseInboxes {
		return nil, err
	}
	act, err := self.newAct(args.Origin)
	if err != nil {
		return nil, err
	}
	// k > 1 goes as an AuthorityProposal this device signs as the first counted signer
	proposal := 1 < plan.Signatures
	if proposal {
		err = act.addProposal(plan.signedType, plan.statement, nil)
	} else {
		err = act.Add(plan.signedType, plan.statement)
	}
	if err != nil {
		return nil, err
	}
	// the act's own reading of the log decides the check, whatever the caller expected
	if _, covered, err := act.CountersignedBytes(); err != nil {
		return nil, err
	} else if covered && args.Check == nil {
		return nil, ErrSidecarActPresence
	}
	act.ready = func() error {
		if plan.AdminSet {
			if _, err := self.newestMemberState(ctx); err != nil {
				return err
			}
		}
		newest, err := self.planMemberRole(ctx, args.MemberId, args.Role, false)
		if err != nil {
			return err
		}
		if newest.signedType != plan.signedType || newest.Signatures != plan.Signatures || !proto.Equal(newest.statement, plan.statement) {
			return ErrMemberRoleChanged
		}
		// a seat that was free as the person read the change may be taken by now
		return newest.Held()
	}
	change := &MemberRoleChange{Plan: plan}
	if proposal {
		change.ProposalId = act.proposalId(0)
	}
	testHookBarrier("config.member_role.sign.before", args.MemberId.String())
	pins, runErr := act.Run(ctx, args.Check)
	testHookBarrier("config.member_role.sign.after", args.MemberId.String())
	switch {
	case errors.Is(runErr, ErrSidecarActPending):
		change.Pending = true
	case runErr != nil:
		return nil, runErr
	}
	if !proposal && 0 < len(pins) && pins[0] != nil {
		change.Entry = pins[0]
		if configRoleInAdminSet(plan.Role) {
			// the block's head may be signed by one who signs the config no longer (QD-1205)
			self.saveBridgeBlockAfter(ctx, change.Entry)
		}
	}
	return change, runErr
}

// A member's role before and after a statement; NewRole is unspecified for one it removes.
type MemberRoleMove struct {
	MemberId Id
	Role     bridge.MemberRole
	NewRole  bridge.MemberRole
}

// The moves an AdminSet makes at this state, in member id order.
func (self *ConfigState) adminSetMoves(adminSet *protocol.AdminSet) ([]MemberRoleMove, error) {
	roles, err := configAdminSetRoles(adminSet)
	if err != nil {
		return nil, err
	}
	moves := []MemberRoleMove{}
	for memberId, newRole := range roles {
		if role := self.members[memberId].GetRole(); role != newRole {
			moves = append(moves, MemberRoleMove{MemberId: memberId, Role: role, NewRole: newRole})
		}
	}
	for memberId, member := range self.members {
		if _, listed := roles[memberId]; !listed && configRoleInAdminSet(member.GetRole()) {
			moves = append(moves, MemberRoleMove{MemberId: memberId, Role: member.GetRole(), NewRole: bridge.MemberRole_MEMBER_ROLE_MEMBER})
		}
	}
	slices.SortFunc(moves, func(a MemberRoleMove, b MemberRoleMove) int { return a.MemberId.Cmp(b.MemberId) })
	return moves, nil
}
