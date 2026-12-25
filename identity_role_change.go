//go:build !ios_extension && !sidecar_http

// A person's role (DESIGN-UI TM6; DESIGN §7.5's roles, §7.9's AdminSet and MemberAdmit rows, D-CORE-13): what a change
// does is planned at the newest verified state, shown, and signed only while that is still what it does.
//
//	outside    between Member, Auditor and Billing admin: a MemberAdmit, one signature by another Owner's or Admin's
//	           device
//	admins     to, from or among Owner, Admin, Network admin and IT admin: an AdminSet, which names every admin again
//	           with this one changed. It takes k of the Owners' and Admins' signatures, the changed person's never
//	           counting. With k over 1 it waits as a proposal RoleChangeTimeout at most, and a later one replaces it
//	           (identity_admin_set_sign.go)
//	threshold  a set asks as many signatures as the one before, but never as many as there are Owners and Admins
//	refused    a role the person has, the last Owner's, an admin role for a person with no device of their own let in,
//	           which nobody could let in afterwards by their invite, and Billing admin or Auditor for an admin, who
//	           becomes a Member first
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
	// How many an admin's change or removal takes before and after, where that differs.
	NeededBefore int `json:"needed_before,omitempty"`
	NeededAfter  int `json:"needed_after,omitempty"`
	// The waiting change this one replaces, in hex.
	Replaces string `json:"replaces,omitempty"`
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

// Plans giving memberId role, to show before SignRoleChange signs it. Signs nothing. ErrSidecarApprovalAuthority where
// this device's signature would not count, as on its own member's role; the file header's refusals otherwise.
func (self *Sidecar) PlanRoleChange(memberId Id, role bridge.MemberRole) (*SidecarRolePlan, error) {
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
	if signedType == bridge.SignedType_SIGNED_MEMBER_ADMIT {
		if !self.memberAdmitSigning(authority, memberId, role).Counts {
			return nil, ErrSidecarApprovalAuthority
		}
		plan.Digest = teamAccessDigest(plan)
		return plan, nil
	}

	nowMs := self.statementTime().UnixMilli()
	adminSet := body.(*protocol.AdminSet)
	roles, err := configAdminSetRoles(adminSet)
	if err != nil {
		return nil, err
	}
	needed, counted := state.Threshold()
	switch signer := (ConfigSigner{Kind: ConfigSignerSidecar, SidecarId: identity.SidecarId}); {
	case configRoleInAdminSet(role) && !self.memberHasDevice(authority, memberId):
		return nil, ErrSidecarRoleNoDevice
	case len(state.countedAt([]ConfigSigner{signer}, ConfigTargets{MemberIds: []Id{memberId}}, max(state.TimeMs(), nowMs))) == 0:
		return nil, ErrSidecarApprovalAuthority
	}
	if configAdminSignerRole(state.Member(memberId).GetRole()) {
		counted -= 1
	}
	if counted < needed {
		return nil, ErrSidecarRoleSigners
	}
	plan.Needed = needed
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

// Signs the change digest names, which PlanRoleChange answered and the person read: ErrSidecarApprovalChanged, with
// nothing signed, where the newest state would make it another by the time of the first signature. ErrSidecarActPresence
// where the log asks a presence check and check is nil.
func (self *Sidecar) SignRoleChange(ctx context.Context, memberId Id, role bridge.MemberRole, digest string, origin SidecarActOrigin, check SidecarPresenceCheck) (*SidecarRoleResult, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActMode
	}
	shown := func() (*SidecarRolePlan, error) {
		plan, err := self.PlanRoleChange(memberId, role)
		if err == nil && plan.Digest != digest {
			err = ErrSidecarApprovalChanged
		}
		return plan, err
	}
	plan, err := shown()
	if err != nil {
		return nil, err
	}
	act, err := self.newAct(origin)
	if err != nil {
		return nil, err
	}
	act.lifetime = self.settings.RoleChangeTimeout
	act.ready = func() error {
		_, err := shown()
		return err
	}
	if 1 < plan.Needed {
		err = act.addProposal(plan.signedType, plan.statement, nil)
	} else {
		err = act.Add(plan.signedType, plan.statement)
	}
	if err != nil {
		return nil, err
	}
	return self.runRoleAct(ctx, act, check)
}

// Runs an act that changes who may do what in the network. The log asks a presence check for most of them, of a device
// with a live presence key alone. In a browser the person's key confirms every one (owner decision 1316): where the log
// asks nothing, it confirms the act's own countersigned bytes before anything is signed, and a browser without a key
// signs nothing.
func (self *Sidecar) runRoleAct(ctx context.Context, act *sidecarAct, check SidecarPresenceCheck) (*SidecarRoleResult, error) {
	countersigned, covered, err := act.CountersignedBytes()
	if err != nil {
		return nil, err
	}
	if covered {
		if check == nil {
			return nil, ErrSidecarActPresence
		}
	} else if err := self.confirmTeamAct(ctx, countersigned); err != nil {
		return nil, err
	}
	result := &SidecarRoleResult{ProposalId: hex.EncodeToString(act.proposalId(0))}
	pins, err := act.Run(ctx, check)
	if errors.Is(err, ErrSidecarActPending) {
		result.Pending = true
		return result, nil
	}
	if err != nil {
		return nil, err
	}
	if 0 < len(pins) {
		result.Entry = pins[0]
	}
	return result, nil
}

// Has the person's presence key confirm an act's countersigned bytes where a browser runs this. ErrSidecarActPresence for
// every answer but their yes.
func (self *Sidecar) confirmTeamAct(ctx context.Context, countersigned []byte) error {
	gate, err := self.openHarnessSave(&harnessSaving{save: HarnessSaveTeamChange, content: countersigned})
	if err != nil || !gate.waits(nil) {
		return err
	}
	// the act is the network's, which every question names, and in no vault
	return gate.confirm(ctx, Id{})
}

// The changes of people that wait for signatures, as TeamAccess lists them: roles, admissions and removals.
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
		case TeamAccessChangeRoles, TeamAccessChangeMemberAdmit, TeamAccessChangeMemberRemove:
			return proposal, nil
		}
	}
	return nil, ErrSidecarTeamProposalUnknown
}

// Signs the waiting change of people proposalId names, whose digest TeamAccess answered and the person read. A device's
// admission and its revocation have paths of their own (DecideApproval, CosignRevokeProposal), which show what those
// need. ErrSidecarApprovalChanged where the change would do something else now; the reasons of
// identity_admin_set_sign.go, and ErrSidecarTeamProposalUnknown where the signature would not count.
func (self *Sidecar) CosignTeamProposal(ctx context.Context, proposalId string, digest string, origin SidecarActOrigin, check SidecarPresenceCheck) (*SidecarRoleResult, error) {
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
		case !proposal.MaySign:
			return nil, ErrSidecarTeamProposalUnknown
		case proposal.Digest != digest:
			return nil, ErrSidecarApprovalChanged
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
	act, err := self.newAct(origin)
	if err != nil {
		return nil, err
	}
	act.ready = func() error {
		_, err := shown()
		return err
	}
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
