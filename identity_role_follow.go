//go:build !ios_extension && !sidecar_http

// That a role follows a group at the company's sign-in provider, as the network's Owners and Admins sign it
// (config_role_follow.go; DESIGN §7.5, §7.6): planned at the newest verified state, shown, and signed only while that is
// still what it does. With k over 1, or while an Owner's signature is missing, it waits as a proposal, as a role's rights
// do (identity_role_rights.go).

package sidecar

import (
	"context"
	"errors"
	"strings"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What a RoleFollow does at the newest verified state.
type SidecarFollowPlan struct {
	RoleKey string `json:"role_key"`
	// The group from then on, as the policy writes it, "" for none.
	Group string `json:"group"`
	// How many Owners and Admins sign, and whether an Owner still has to.
	Needed     int  `json:"needed"`
	NeedsOwner bool `json:"needs_owner,omitempty"`
	// SHA-256 of all this says, in hex: what SignRoleFollow takes.
	Digest string `json:"digest"`

	statement *bridge.RoleFollow
}

// The role that a TeamAccessRole's key names, where it can follow a group.
func configFollowRoleOfKey(key string) (ConfigFollowRole, bool) {
	for _, builtIn := range teamAccessBuiltInRoles {
		if key == TeamAccessRoleBuiltIn+":"+builtIn.name && ConfigRoleCanFollow(builtIn.role) {
			return ConfigFollowRole{BuiltIn: builtIn.role}, true
		}
	}
	if text, own := strings.CutPrefix(key, teamAccessOwnRolePrefix); own {
		if roleId, err := ParseId(text); err == nil && roleId != (Id{}) {
			return ConfigFollowRole{RoleId: roleId}, true
		}
	}
	return ConfigFollowRole{}, false
}

// Plans that the role with roleKey follows group, "" for none. Signs nothing. ErrSidecarRoleSame where it does already,
// and the refusals of PlanRoleRights.
func (self *Sidecar) PlanRoleFollow(roleKey string, group string) (*SidecarFollowPlan, error) {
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
	role, found := configFollowRoleOfKey(roleKey)
	if !found {
		return nil, ErrDirectoryRolesMoved
	}
	if group != "" {
		if group, err = parseAclRoleGroup(true)(group); err != nil {
			return nil, err
		}
	}
	row := state.roleFollows[role]
	statement := &bridge.RoleFollow{RoleId: role.roleIdBytes(), BuiltIn: role.BuiltIn, GroupSha256: ConfigFollowGroupSha256(group), ReplacesAt: row.GetAt()}
	if state.RoleFollowsGroup(role, group) || group == "" && len(row.GetGroupSha256()) == 0 {
		return nil, ErrSidecarRoleSame
	}
	if _, err := state.checkRoleFollowBody(statement, state.Pin().GetVersion()+1); err != nil {
		return nil, errors.Join(ErrSidecarRightsLimit, err)
	}
	plan := &SidecarFollowPlan{RoleKey: roleKey, Group: group, statement: statement}
	if plan.Needed, plan.NeedsOwner, err = self.teamSignatures(state, statement, nil); err != nil {
		if errors.Is(err, ErrSidecarApprovalAuthority) && !self.mayGiveRights(state) {
			err = ErrSidecarRightsNotHeld
		}
		return nil, err
	}
	plan.Digest = teamAccessDigest(plan)
	return plan, nil
}

// Signs the change that digest names, as SignRoleRights does.
func (self *Sidecar) SignRoleFollow(ctx context.Context, roleKey string, group string, digest string, origin SidecarActOrigin, check SidecarPresenceCheck) (*SidecarRoleResult, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActMode
	}
	shown := func() (*SidecarFollowPlan, error) {
		plan, err := self.PlanRoleFollow(roleKey, group)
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
		err = act.addProposal(bridge.SignedType_SIGNED_ROLE_FOLLOW, plan.statement, nil)
	} else {
		err = act.Add(bridge.SignedType_SIGNED_ROLE_FOLLOW, plan.statement)
	}
	if err != nil {
		return nil, err
	}
	return self.runRoleAct(ctx, act, check)
}

// The group that the log says the role follows, as the policy calls it, "" for none. The devices take the role from whoever
// left it, also from one who was given the role by hand since (directory_roles_leave.go), which a plan that gives it says.
func (self *Sidecar) followedGroupShown(state *ConfigState, role ConfigFollowRole) string {
	if len(state.roleFollows[role].GetGroupSha256()) == 0 {
		return ""
	}
	view, err := self.teamAccessView()
	if err != nil {
		return ""
	}
	group := view.followedGroup(role)
	if !state.RoleFollowsGroup(role, group) {
		// the policy names another one, and no device acts on it
		return ""
	}
	return DirectoryGroupShown(group)
}
