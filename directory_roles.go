//go:build !ios_extension && !sidecar_http

// The network's roles beside the groups at the company's sign-in provider (DESIGN §7.5, §7.6; DESIGN-UI TM8): which role
// follows which group, whose group has a role that they lack, and who left a group and still has its role.
//
//	pair     the policy's roles block names the group of an own role or of Admin, Billing admin and Auditor. The log says
//	         that the role follows it (config_role_follow.go), without which nobody loses a role by leaving
//	waiting  somebody in the group who lacks the role, or a part of it: the access of its group in the policy, or the
//	         rights that the log gives. A person confirms them by name (directory_roles_change.go)
//	leaving  somebody whom the provider took out of the group and who still has the role. The network's own devices end
//	         that by themselves (directory_roles_leave.go), so what is listed here is what they can't, or didn't
//	beside   somebody with the role whom the provider never named in the group keeps it, and is no one's to take
//	owner    an Owner has more than any built-in role that follows a group, so none is given to one. A role of the
//	         network's own is, for the access that it gives

package sidecar

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// How long after somebody left a group their role is a person's to take, whatever kept the devices from it: an hour.
const directoryRoleLeaveShownMillis = 60 * 60 * 1000

// Why somebody can't be given the role now, or still has one that they should lose (DirectoryRolePerson.Reason).
const (
	// none of their devices is let in and stands, which this role takes
	DirectoryRoleNoDevice = "no_device"
	// another change of who has this role waits for its signatures
	DirectoryRoleWaits = "waits"
	// without this Admin the network would ask fewer signatures
	DirectoryRoleSignatures = "signatures"
	// they are an Owner, whom no built-in role is given in its place
	DirectoryRoleOwner = "owner"
	// they have a built-in role that comes first, by a person's hand or by another of their groups
	DirectoryRoleOther = "other_role"
)

// A role that can follow a group.
type DirectoryRole struct {
	// TeamAccessRole.Key, its kind and its name
	Key  string `json:"key"`
	Kind string `json:"kind"`
	Name string `json:"name"`
	// the group that it follows, as the policy writes it, "" for none, and whether the log says so too
	Group  string `json:"group,omitempty"`
	Signed bool   `json:"signed,omitempty"`
	// it lets its people manage something, or is a built-in one
	Manages bool `json:"manages,omitempty"`
	// an own role's id, its group in the policy, and the rights that the log gives with everybody who holds them
	RoleId      *Id      `json:"role_id,omitempty"`
	PolicyGroup string   `json:"policy_group,omitempty"`
	Rights      []string `json:"rights,omitempty"`
	HolderIds   []Id     `json:"holder_ids,omitempty"`
	// who has the role by the policy, or has the built-in one
	MemberIds []Id `json:"member_ids,omitempty"`
	// Admin: whom no device takes it from, since their going would change how many signatures are asked
	KeptIds []Id `json:"kept_ids,omitempty"`

	role ConfigFollowRole
}

// Whether the member has the whole role: its part in the policy and the rights that the log gives. A part that the role
// doesn't have is one that everybody has.
func (self *DirectoryRole) Has(memberId Id) bool {
	if self.RoleId == nil {
		return slices.Contains(self.MemberIds, memberId)
	}
	return slices.Contains(self.MemberIds, memberId) && (len(self.Rights) == 0 || slices.Contains(self.HolderIds, memberId))
}

// Who loses the role as soon as it follows the group, since the provider took them out of it earlier, by their addresses.
// One with a Reason keeps it until a person decides.
func (self *DirectoryRoles) Losing(role *DirectoryRole, group string) []*DirectoryRolePerson {
	losing := []*DirectoryRolePerson{}
	for _, row := range self.Groups {
		if role == nil || row.Group != group {
			continue
		}
		for _, person := range row.Left {
			if !slices.Contains(role.MemberIds, person.MemberId) && !slices.Contains(role.HolderIds, person.MemberId) {
				continue
			}
			loses := &DirectoryRolePerson{MemberId: person.MemberId, Email: person.Email, Group: row.Group, GroupName: row.Name, RoleKey: role.Key, SinceMillis: person.SinceMillis}
			if slices.Contains(role.KeptIds, person.MemberId) {
				loses.Reason = DirectoryRoleSignatures
			} else {
				loses.KeysUntilMillis = directoryRoleKeysUntil(role, person.SinceMillis, self.AtMillis)
			}
			losing = append(losing, loses)
		}
	}
	slices.SortFunc(losing, func(a *DirectoryRolePerson, b *DirectoryRolePerson) int {
		return cmp.Or(cmp.Compare(a.Email, b.Email), a.MemberId.Cmp(b.MemberId))
	})
	return losing
}

// Until when at the latest somebody who left at sinceMillis keeps a role for the keys that go with it, 0 where that is over
// or the role has none (holdDirectoryLeave).
func directoryRoleKeysUntil(role *DirectoryRole, sinceMillis int64, nowMillis int64) int64 {
	until := sinceMillis + DefaultDirectoryRolesSettings().KeysWait.Milliseconds()
	if role.RoleId != nil || until <= nowMillis {
		return 0
	}
	return until
}

// The role that a proposal of TeamAccess names, by its id or as a built-in one; nil for none.
func (self *DirectoryRoles) RoleOf(roleId *Id, builtIn string) *DirectoryRole {
	for _, role := range self.Roles {
		if roleId != nil && role.RoleId != nil && *role.RoleId == *roleId || roleId == nil && role.RoleId == nil && role.Name == builtIn {
			return role
		}
	}
	return nil
}

// A group, and the role that follows it.
type DirectoryRoleGroup struct {
	// as the policy writes it, which names it here too
	Group string `json:"group"`
	// as the provider calls it, or as the policy did for one that the provider no longer tells of
	Name         string `json:"name"`
	Source       string `json:"source,omitempty"`
	Gone         bool   `json:"gone,omitempty"`
	PersonCount  int    `json:"person_count"`
	OutsideCount int64  `json:"outside_count,omitempty"`
	RoleKey      string `json:"role_key,omitempty"`
	// its people who are in the network
	MemberIds []Id `json:"member_ids,omitempty"`
	// those in the network whom the provider took out of it
	Left []*DirectoryGroupPerson `json:"left,omitempty"`
}

// Somebody whose group and role differ.
type DirectoryRolePerson struct {
	MemberId    Id     `json:"member_id"`
	Email       string `json:"email"`
	Group       string `json:"group"`
	GroupName   string `json:"group_name"`
	RoleKey     string `json:"role_key"`
	SinceMillis int64  `json:"since_millis"`
	Reason      string `json:"reason,omitempty"`
	// they keep the role until a device that has the keys that go with it is on, at the latest until then (KeysWait); 0
	// for one who loses it at the next pass
	KeysUntilMillis int64 `json:"keys_until_millis,omitempty"`
	// Leaving: the addresses by which the role's group in the policy names them
	PolicyEmails []string `json:"policy_emails,omitempty"`
}

// All of it at one state.
type DirectoryRoles struct {
	// when it was read
	AtMillis  int64                  `json:"at_millis"`
	Connected bool                   `json:"connected"`
	SyncOn    bool                   `json:"sync_on"`
	Groups    []*DirectoryRoleGroup  `json:"groups"`
	Roles     []*DirectoryRole       `json:"roles"`
	Waiting   []*DirectoryRolePerson `json:"waiting"`
	Leaving   []*DirectoryRolePerson `json:"leaving"`
	// groups or people beyond what one read takes
	More bool `json:"more,omitempty"`
	// this device's person is an Owner or Admin, who alone change any of this
	MayChange bool `json:"may_change"`
}

// What the two sides are read from.
type directoryRolesRead struct {
	groups *DirectoryGroups
	view   *TeamAccessView
	state  *ConfigState
	roles  []*DirectoryRole
	nowMs  int64
}

// The groups that the api of this device tells of.
func (self *Sidecar) DirectoryGroups(ctx context.Context) (*DirectoryGroups, error) {
	if self.sidecarApi == nil {
		return nil, ErrSidecarClosed
	}
	return self.sidecarApi.DirectoryGroups(ctx)
}

// Reads every role beside the group it is paired with and what the log says about it, at one verified state.
func (self *Sidecar) readDirectoryRoles(groups *DirectoryGroups) (*directoryRolesRead, error) {
	view, err := self.teamAccessView()
	if err != nil {
		return nil, err
	}
	read := &directoryRolesRead{groups: groups, view: view, state: view.source.State, nowMs: self.statementTime().UnixMilli()}
	for _, held := range view.roles {
		role := &DirectoryRole{Key: held.Key, Kind: held.Kind, Name: held.Name, Group: held.DirectoryGroup, Signed: held.Follows}
		switch {
		case held.Kind == TeamAccessRoleBuiltIn && ConfigRoleCanFollow(TeamAccessRoleOf(held.Name)):
			role.role, role.Manages = ConfigFollowRole{BuiltIn: TeamAccessRoleOf(held.Name)}, true
		case held.Kind == TeamAccessRoleOwn && held.Group != "":
			row := read.state.roleRights[*held.RoleId]
			role.role, role.RoleId, role.PolicyGroup = ConfigFollowRole{RoleId: *held.RoleId}, held.RoleId, held.Group
			role.Manages, role.Rights = row.GetRights() != 0, MemberRights(row.GetRights()).Names()
			for _, memberBytes := range row.GetMemberIds() {
				role.HolderIds = append(role.HolderIds, Id(memberBytes))
			}
		default:
			continue
		}
		for _, person := range held.People {
			if person.MemberId != nil && person.Member {
				role.MemberIds = append(role.MemberIds, *person.MemberId)
				if role.role.BuiltIn == bridge.MemberRole_MEMBER_ROLE_ADMIN && !read.state.thresholdKeptWithout(*person.MemberId) {
					role.KeptIds = append(role.KeptIds, *person.MemberId)
				}
			}
		}
		read.roles = append(read.roles, role)
	}
	return read, nil
}

// The role that was read under this key, or nil.
func (self *directoryRolesRead) role(key string) *DirectoryRole {
	for _, role := range self.roles {
		if role.Key == key {
			return role
		}
	}
	return nil
}

// Whether the member has the role's part in the policy, and its part in the log. A part that the role doesn't have is
// one that everybody has.
func (self *directoryRolesRead) holds(role *DirectoryRole, memberId Id) (inPolicy bool, inLog bool) {
	inPolicy = role.PolicyGroup == "" || slices.Contains(role.MemberIds, memberId)
	if role.role.BuiltIn == bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED && self.state.roleRights[role.role.RoleId].GetRights() == 0 {
		return inPolicy, true
	}
	return inPolicy, self.state.followRoleHeld(role.role, memberId)
}

// Whether the member has anything of the role.
func (self *directoryRolesRead) holdsAny(role *DirectoryRole, memberId Id) bool {
	return role.PolicyGroup != "" && slices.Contains(role.MemberIds, memberId) || self.state.followRoleHeld(role.role, memberId)
}

// Whether a change of who has the role waits for its signatures.
func (self *directoryRolesRead) waits(role *DirectoryRole) bool {
	for _, proposal := range self.state.proposals {
		if !proposal.open(self.nowMs) {
			continue
		}
		switch body := proposal.statement.body.(type) {
		case *protocol.AdminSet:
			if role.role.BuiltIn == bridge.MemberRole_MEMBER_ROLE_ADMIN {
				return true
			}
		case *bridge.RoleRights:
			if role.role.BuiltIn == bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED && configIdOrZero(body.GetRoleId()) == role.role.RoleId {
				return true
			}
		}
	}
	return false
}

// Whether an earlier built-in role than this one is the member's by another group: Admin, then Billing admin, then
// Auditor, since a person has one. And whether they have one by a person's hand, which this one would take from them.
func (self *directoryRolesRead) otherBuiltIn(role *DirectoryRole, memberId Id) bool {
	if role.role.BuiltIn == bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED {
		return false
	}
	if held := self.state.Member(memberId).GetRole(); held != bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED && held < role.role.BuiltIn {
		return true
	}
	for _, other := range self.roles {
		if other.role.BuiltIn == bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED || role.role.BuiltIn <= other.role.BuiltIn || other.Group == "" {
			continue
		}
		if group := self.groups.Named(other.Group); group != nil && slices.ContainsFunc(group.People, func(person *DirectoryGroupPerson) bool {
			return person.In && person.MemberId == memberId
		}) {
			return true
		}
	}
	return false
}

// Why nobody can give the person this role now, "" where somebody can.
func (self *directoryRolesRead) notGivable(role *DirectoryRole, memberId Id) string {
	switch {
	case role.role.BuiltIn != bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED && self.state.Member(memberId).GetRole() == bridge.MemberRole_MEMBER_ROLE_OWNER:
		return DirectoryRoleOwner
	case self.otherBuiltIn(role, memberId):
		return DirectoryRoleOther
	case role.Manages && self.waits(role):
		return DirectoryRoleWaits
	case role.Manages && !self.state.memberStands(memberId, self.nowMs):
		return DirectoryRoleNoDevice
	}
	return ""
}

// The two lists of one role.
func (self *directoryRolesRead) differ(role *DirectoryRole, group *DirectoryGroup) (waiting []*DirectoryRolePerson, leaving []*DirectoryRolePerson) {
	for _, person := range group.People {
		member := self.state.Member(person.MemberId)
		if member == nil {
			continue
		}
		row := &DirectoryRolePerson{MemberId: person.MemberId, Email: person.Email, Group: role.Group, GroupName: group.Name, RoleKey: role.Key, SinceMillis: person.SinceMillis}
		if person.In {
			inPolicy, inLog := self.holds(role, person.MemberId)
			if inPolicy && inLog {
				continue
			}
			for _, address := range self.view.memberAddresses(person.MemberId) {
				if strings.EqualFold(address, person.Email) {
					// as the policy writes it already
					row.Email = address
				}
			}
			row.Reason = self.notGivable(role, person.MemberId)
			waiting = append(waiting, row)
			continue
		}
		if !self.holdsAny(role, person.MemberId) {
			continue
		}
		switch {
		case role.role.BuiltIn == bridge.MemberRole_MEMBER_ROLE_ADMIN && self.waits(role):
			row.Reason = DirectoryRoleWaits
		case role.role.BuiltIn == bridge.MemberRole_MEMBER_ROLE_ADMIN && !self.state.thresholdKeptWithout(person.MemberId):
			row.Reason = DirectoryRoleSignatures
		case role.Signed && self.nowMs < person.SinceMillis+directoryRoleLeaveShownMillis:
			// the devices are about to end it
			continue
		}
		if row.Reason == "" && role.Signed {
			row.KeysUntilMillis = directoryRoleKeysUntil(role, person.SinceMillis, self.nowMs)
		}
		row.PolicyEmails = self.policyEmails(role, person.MemberId)
		leaving = append(leaving, row)
	}
	return waiting, leaving
}

// The groups and roles now, whom they differ for, the longest first.
func (self *Sidecar) DirectoryRoles(ctx context.Context) (*DirectoryRoles, error) {
	groups, err := self.DirectoryGroups(ctx)
	if err != nil {
		return nil, err
	}
	read, err := self.readDirectoryRoles(groups)
	if err != nil {
		return nil, err
	}
	return read.answer(self.mayGiveRights(read.state)), nil
}

// What the page shows: each role with its group, the people whose group has a role they lack, and those who left a group and keep
// its role.
func (self *directoryRolesRead) answer(mayChange bool) *DirectoryRoles {
	answer := &DirectoryRoles{AtMillis: self.nowMs, Connected: self.groups.Connected, SyncOn: self.groups.SyncOn, More: self.groups.More, MayChange: mayChange,
		Groups: []*DirectoryRoleGroup{}, Roles: self.roles, Waiting: []*DirectoryRolePerson{}, Leaving: []*DirectoryRolePerson{}}
	followed := map[Id]*DirectoryRole{}
	for _, role := range self.roles {
		if role.Group == "" {
			continue
		}
		group := self.groups.Named(role.Group)
		if group == nil {
			answer.Groups = append(answer.Groups, &DirectoryRoleGroup{Group: role.Group, Name: DirectoryGroupShown(role.Group), Gone: true, RoleKey: role.Key})
			continue
		}
		followed[group.GroupId] = role
		waiting, leaving := self.differ(role, group)
		answer.Waiting, answer.Leaving = append(answer.Waiting, waiting...), append(answer.Leaving, leaving...)
	}
	for _, group := range self.groups.Groups {
		row := &DirectoryRoleGroup{Group: group.Selector(self.groups.Domain), Name: group.Name, Source: group.Source, OutsideCount: group.OutsideCount}
		if role := followed[group.GroupId]; role != nil {
			// as the policy writes it, whatever the group is called by now
			row.Group, row.RoleKey = role.Group, role.Key
		}
		for _, person := range group.People {
			switch {
			case self.state.Member(person.MemberId) == nil:
			case person.In:
				row.PersonCount += 1
				row.MemberIds = append(row.MemberIds, person.MemberId)
			default:
				row.Left = append(row.Left, person)
			}
		}
		answer.Groups = append(answer.Groups, row)
	}
	slices.SortStableFunc(answer.Groups, func(a *DirectoryRoleGroup, b *DirectoryRoleGroup) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Group, b.Group))
	})
	for _, people := range [][]*DirectoryRolePerson{answer.Waiting, answer.Leaving} {
		slices.SortStableFunc(people, func(a *DirectoryRolePerson, b *DirectoryRolePerson) int {
			// those whom nobody can be asked about stand last
			return cmp.Or(cmp.Compare(min(len(a.Reason), 1), min(len(b.Reason), 1)), cmp.Compare(a.SinceMillis, b.SinceMillis), cmp.Compare(a.Email, b.Email), a.MemberId.Cmp(b.MemberId))
		})
	}
	return answer
}
