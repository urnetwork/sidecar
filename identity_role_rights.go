//go:build !ios_extension && !sidecar_http

// The rights that one of the network's own roles gives, and who holds them (DESIGN §7.5; owner decisions 1286, 1290), as
// a person changes them: planned at the newest verified state, shown, and signed only while that is still what it does.
// What the log asks of it config_rights.go says. This file adds the refusals that a person can act on:
//
//	off        the network hasn't turned the team_roles feature on
//	read       another right without read beside it
//	device     somebody who gains a right has no device of their own let in
//	held       only an Owner and an Admin give and take rights, never by what an own role gave them; and billing takes an
//	           Owner's signature, of whom none is left to sign
//	address    each person who gains is the one whose address was shown (identity_team_address.go)
//
// With k over 1, or while an Owner's signature is missing, it waits as a proposal, RoleChangeTimeout at most. A later one
// for the same role doesn't replace it: the log completes only what was written against the row that stands.

package sidecar

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	ErrSidecarRightsOff = errors.New("this network's own roles aren't turned on yet")
	// This device's person is no Owner or Admin, or nobody is left who could sign for a right in it.
	ErrSidecarRightsNotHeld = errors.New("nobody who can sign this may give or take that right")
	ErrSidecarRightsRead    = errors.New("every other right needs read beside it")
	// None of the devices of somebody who gains a right is let in and stands.
	ErrSidecarRightsNoDevice = errors.New("a person has no device of their own in the network yet")
	ErrSidecarRightsLimit    = errors.New("more roles with rights, or more people in one, than a network has")
)

// What a change of a role's rights and holders does at the newest verified state.
type SidecarRightsPlan struct {
	RoleId Id `json:"role_id"`
	// The role's rights before and after.
	Before []string `json:"before"`
	After  []string `json:"after"`
	// Everybody whose rights in this role change, in id order.
	People []*TeamAccessRightsChange `json:"people"`
	// The signatures the change takes; over 1 it waits for the others.
	Needed int `json:"needed"`
	// An Owner has to sign, since it gives or takes billing, and this device's signature is no Owner's.
	NeedsOwner bool `json:"needs_owner,omitempty"`
	// The waiting changes of the same role, in hex: the first to complete ends the others.
	Waiting []string `json:"waiting,omitempty"`
	// The group at the sign-in provider that the role follows, where the change gives somebody something, else "": whoever
	// left it loses the role again.
	FollowsGroup string `json:"follows_group,omitempty"`
	// What SignRoleRights takes: SHA-256 of the rest, in hex.
	Digest string `json:"digest"`

	statement *bridge.RoleRights
}

// Plans giving roleId these rights and holders, each as a whole, to show before SignRoleRights signs it. rights 0 with
// nobody named takes everything. addresses has the address that was shown for each person who gains something, empty for
// one who has none. Signs nothing. ErrSidecarRoleSame where it changes nothing; the file header's refusals otherwise.
func (self *Sidecar) PlanRoleRights(roleId Id, rights MemberRights, memberIds []Id, addresses map[Id]string) (*SidecarRightsPlan, error) {
	state, err := self.memberRevokeState()
	if err != nil {
		return nil, err
	}
	authority := self.authority()
	if authority == nil || self.currentIdentity() == nil {
		return nil, ErrSidecarActNoAuthority
	}
	if _, capable := self.approvalCapableAdmission(authority); !capable {
		return nil, ErrSidecarApprovalAuthority
	}
	if !state.AuthFeatureOn(AuthFeatureTeamRoles) {
		return nil, ErrSidecarRightsOff
	}
	row := state.roleRights[roleId]
	statement := &bridge.RoleRights{RoleId: roleId.Bytes(), Rights: uint32(rights), ReplacesAt: configRoleRightsRowAt(row)}
	holderIds := slices.Clone(memberIds)
	slices.SortFunc(holderIds, Id.Cmp)
	for _, memberId := range slices.Compact(holderIds) {
		if state.Member(memberId) == nil {
			return nil, ErrSidecarRoleMember
		}
		statement.MemberIds = append(statement.MemberIds, memberId.Bytes())
	}
	switch {
	case rights != 0 && !rights.Has(MemberRightRead):
		return nil, ErrSidecarRightsRead
	case ConfigRoleRightsMemberMaxCount < len(statement.MemberIds):
		return nil, ErrSidecarRightsLimit
	}

	people := teamAccessRightsChanges(state, statement)
	if len(people) == 0 {
		if _, _, err := configRoleRightsChange(state, statement); err != nil {
			return nil, err
		}
		return nil, ErrSidecarRoleSame
	}
	changedIds, gainingIds := []Id{}, []Id{}
	for _, change := range people {
		changedIds = append(changedIds, change.MemberId)
		if len(change.Gains) != 0 {
			gainingIds = append(gainingIds, change.MemberId)
		}
	}
	timeMs := max(state.TimeMs(), self.statementTime().UnixMilli())
	if len(state.deviceless(statement, timeMs)) != 0 {
		return nil, ErrSidecarRightsNoDevice
	}
	if _, _, err := state.checkRoleRightsBody(statement, state.Pin().GetVersion()+1); err != nil {
		// everything else it refuses is answered above
		return nil, errors.Join(ErrSidecarRightsLimit, err)
	}

	plan := &SidecarRightsPlan{
		RoleId: roleId, Before: MemberRights(row.GetRights()).Names(), After: rights.Names(), People: people, statement: statement,
	}
	if len(gainingIds) != 0 {
		plan.FollowsGroup = self.followedGroupShown(state, ConfigFollowRole{RoleId: roleId})
	}
	plan.Needed, plan.NeedsOwner, err = self.teamSignatures(state, statement, changedIds)
	switch {
	case errors.Is(err, ErrSidecarApprovalAuthority) && !self.mayGiveRights(state),
		errors.Is(err, ErrSidecarRoleSigners) && plan.NeedsOwner && !state.ownerLeft(changedIds, timeMs):
		return nil, ErrSidecarRightsNotHeld
	case err != nil:
		return nil, err
	}
	checked, err := self.checkTeamAddresses(gainingIds, addresses)
	if err != nil {
		return nil, err
	}
	for _, change := range people {
		if len(change.Gains) != 0 {
			change.Address, change.NoAddress = checked[change.MemberId], checked[change.MemberId] == ""
		}
	}
	for _, proposal := range state.proposals {
		if body, ok := proposal.statement.body.(*bridge.RoleRights); ok && configIdOrZero(body.GetRoleId()) == roleId && proposal.open(timeMs) {
			plan.Waiting = append(plan.Waiting, hex.EncodeToString(proposal.id[:]))
		}
	}
	slices.Sort(plan.Waiting)
	plan.Digest = teamAccessDigest(plan)
	return plan, nil
}

// Whether this device's person is an Owner or an Admin, who alone give and take rights.
func (self *Sidecar) mayGiveRights(state *ConfigState) bool {
	identity := self.currentIdentity()
	if identity == nil {
		return false
	}
	memberId, untagged := configRowMember(state.SidecarRow(identity.SidecarId))
	return untagged && configAdminSignerRole(state.Member(memberId).GetRole())
}

// Signs the change digest names, which PlanRoleRights answered for the same addresses and the person read:
// ErrSidecarApprovalChanged, with nothing signed, where the newest state would make it another by the time of the first
// signature. ErrSidecarActPresence where the log asks a presence check and check is nil.
func (self *Sidecar) SignRoleRights(ctx context.Context, roleId Id, rights MemberRights, memberIds []Id, addresses map[Id]string, digest string,
	origin SidecarActOrigin, check SidecarPresenceCheck) (*SidecarRoleResult, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActMode
	}
	shown := func() (*SidecarRightsPlan, error) {
		plan, err := self.PlanRoleRights(roleId, rights, memberIds, addresses)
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
		err = act.addProposal(bridge.SignedType_SIGNED_ROLE_RIGHTS, plan.statement, nil)
	} else {
		err = act.Add(bridge.SignedType_SIGNED_ROLE_RIGHTS, plan.statement)
	}
	if err != nil {
		return nil, err
	}
	return self.runRoleAct(ctx, act, check)
}
