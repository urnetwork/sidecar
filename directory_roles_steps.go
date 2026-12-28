//go:build !ios_extension && !sidecar_http

// What a person's change of the roles that follow groups is made of (DESIGN-UI TM8): each step an act that there is
// already, with its own plan, digest, signatures and unlock, in the order in which a change that stops halfway takes
// nothing from anybody and can be asked again:
//
//	follow    the policy names the group for the role, then the log says that it follows (identity_role_follow.go)
//	unfollow  the log, then the policy. Whoever has the role keeps it
//	give      by role: the policy lists the people in its group, then the log gives them its rights; or their built-in role
//	take      the other way round, for one person
//
// A caller plans every step, shows the change as a whole, and signs step by step only what it planned.

package sidecar

import (
	"errors"
	"slices"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What a change does (DirectoryRolesChange.Act).
const (
	DirectoryRolesFollow   = "follow"
	DirectoryRolesUnfollow = "unfollow"
	DirectoryRolesGive     = "give"
	DirectoryRolesTake     = "take"
)

// Which act a step is (DirectoryRolesStep.Kind).
const (
	// SaveAclPolicyEdits, with Edits and Members
	DirectoryRolesStepPolicy = "policy"
	// SignRoleFollow, with RoleKey and Group
	DirectoryRolesStepFollow = "follow"
	// SignRoleRights, with RoleId, Rights, MemberIds and Addresses
	DirectoryRolesStepRights = "rights"
	// SignRoleChange, with MemberIds' one, Role and its address
	DirectoryRolesStepRole = "role"
)

// The group, the role or the person is another one by now, or none.
var ErrDirectoryRolesMoved = errors.New("the groups or the roles changed since this was shown: look at them again")

// The change a person asked for: what to do, to which role and group, and for which people.
type DirectoryRolesChange struct {
	Act string `json:"act"`
	// follow and unfollow: the role and, for follow, the group as DirectoryRoleGroup.Group has it
	RoleKey string `json:"role_key,omitempty"`
	Group   string `json:"group,omitempty"`
	// give and take: rows of Waiting or Leaving
	People []*DirectoryRolePerson `json:"people,omitempty"`
}

// One act of such a change, with the values that this kind of step takes.
type DirectoryRolesStep struct {
	Kind      string           `json:"kind"`
	Edits     []*AclPolicyEdit `json:"edits,omitempty"`
	Members   map[string]Id    `json:"members,omitempty"`
	RoleKey   string           `json:"role_key,omitempty"`
	Group     string           `json:"group,omitempty"`
	RoleId    *Id              `json:"role_id,omitempty"`
	Rights    []string         `json:"rights,omitempty"`
	MemberIds []Id             `json:"member_ids,omitempty"`
	Role      string           `json:"role,omitempty"`
	// by whom a step gives something, the address that was shown for them
	Addresses map[Id]string `json:"-"`
}

// The rights as a statement has them.
func (self *DirectoryRolesStep) memberRights() (rights MemberRights, err error) {
	for _, name := range self.Rights {
		right, err := ParseMemberRight(name)
		if err != nil {
			return 0, err
		}
		rights |= right
	}
	return rights, nil
}

// The role on the page under this key, or nil.
func (self *DirectoryRoles) role(key string) *DirectoryRole {
	for _, role := range self.Roles {
		if role.Key == key {
			return role
		}
	}
	return nil
}

// The edit of the policy that lets the role follow group, "" for none.
func (self *DirectoryRole) followEdit(group string) *AclPolicyEdit {
	edit := &AclPolicyEdit{Act: AclPolicyEditRoleDirectory, RoleId: self.RoleId, Directory: group}
	if self.RoleId == nil {
		edit.BuiltIn = self.Name
	}
	return edit
}

// The rights step that leaves the role with these holders.
func (self *DirectoryRole) rightsStep(holderIds []Id, addresses map[Id]string) *DirectoryRolesStep {
	slices.SortFunc(holderIds, Id.Cmp)
	step := &DirectoryRolesStep{Kind: DirectoryRolesStepRights, RoleKey: self.Key, RoleId: self.RoleId, Rights: self.Rights, MemberIds: slices.Compact(holderIds), Addresses: addresses}
	if len(step.MemberIds) == 0 {
		// a role that nobody holds has no rights either
		step.Rights = []string{}
	}
	return step
}

// The steps of change on what this read says. ErrDirectoryRolesMoved where it names something that isn't there.
func (self *DirectoryRoles) Steps(change *DirectoryRolesChange) ([]*DirectoryRolesStep, error) {
	switch change.Act {
	case DirectoryRolesFollow, DirectoryRolesUnfollow:
		return self.followSteps(change)
	case DirectoryRolesGive, DirectoryRolesTake:
		return self.peopleSteps(change)
	}
	return nil, ErrDirectoryRolesMoved
}

// The steps that make a role follow a group or stop following it, refused where the page the person saw no longer holds.
func (self *DirectoryRoles) followSteps(change *DirectoryRolesChange) ([]*DirectoryRolesStep, error) {
	role := self.role(change.RoleKey)
	if role == nil {
		return nil, ErrDirectoryRolesMoved
	}
	policy, logged := &DirectoryRolesStep{Kind: DirectoryRolesStepPolicy}, []*DirectoryRolesStep{}
	if change.Act == DirectoryRolesUnfollow {
		if role.Group == "" {
			return nil, ErrDirectoryRolesMoved
		}
		if role.Signed {
			logged = append(logged, &DirectoryRolesStep{Kind: DirectoryRolesStepFollow, RoleKey: role.Key})
		}
		policy.Edits = append(policy.Edits, role.followEdit(""))
		return append(logged, policy), nil
	}
	if !slices.ContainsFunc(self.Groups, func(group *DirectoryRoleGroup) bool { return group.Group == change.Group && !group.Gone }) {
		return nil, ErrDirectoryRolesMoved
	}
	for _, other := range self.Roles {
		if other == role || other.Group != change.Group {
			continue
		}
		// a group stands for one role
		if other.Signed {
			logged = append(logged, &DirectoryRolesStep{Kind: DirectoryRolesStepFollow, RoleKey: other.Key})
		}
		policy.Edits = append(policy.Edits, other.followEdit(""))
	}
	if role.Group != change.Group {
		policy.Edits = append(policy.Edits, role.followEdit(change.Group))
	}
	if role.Group != change.Group || !role.Signed {
		logged = append(logged, &DirectoryRolesStep{Kind: DirectoryRolesStepFollow, RoleKey: role.Key, Group: change.Group})
	}
	if len(policy.Edits) == 0 {
		return logged, nil
	}
	return append([]*DirectoryRolesStep{policy}, logged...), nil
}

// The steps that give or take roles for the chosen people, refused where the list the person saw has changed.
func (self *DirectoryRoles) peopleSteps(change *DirectoryRolesChange) ([]*DirectoryRolesStep, error) {
	gives, listed := change.Act == DirectoryRolesGive, self.Waiting
	if !gives {
		listed = self.Leaving
	}
	byRole := map[string][]*DirectoryRolePerson{}
	for _, asked := range change.People {
		i := slices.IndexFunc(listed, func(row *DirectoryRolePerson) bool {
			return asked != nil && row.MemberId == asked.MemberId && row.RoleKey == asked.RoleKey && row.Email == asked.Email
		})
		if i < 0 || gives && listed[i].Reason != "" {
			return nil, ErrDirectoryRolesMoved
		}
		byRole[asked.RoleKey] = append(byRole[asked.RoleKey], listed[i])
	}
	steps := []*DirectoryRolesStep{}
	policy := &DirectoryRolesStep{Kind: DirectoryRolesStepPolicy, Members: map[string]Id{}}
	for _, role := range self.Roles {
		people := byRole[role.Key]
		if len(people) == 0 {
			continue
		}
		if role.RoleId == nil {
			for _, person := range people {
				step := &DirectoryRolesStep{Kind: DirectoryRolesStepRole, RoleKey: role.Key, MemberIds: []Id{person.MemberId}, Role: role.Name,
					Addresses: map[Id]string{person.MemberId: person.Email}}
				if !gives {
					step.Role = teamAccessRoleName(bridge.MemberRole_MEMBER_ROLE_MEMBER)
				}
				steps = append(steps, step)
			}
			continue
		}
		holderIds, addresses := slices.Clone(role.HolderIds), map[Id]string{}
		for _, person := range people {
			addresses[person.MemberId] = person.Email
			if gives {
				holderIds = append(holderIds, person.MemberId)
				if !slices.Contains(role.MemberIds, person.MemberId) {
					policy.Edits = append(policy.Edits, &AclPolicyEdit{Act: AclPolicyEditPersonAdd, Group: role.PolicyGroup, Email: person.Email})
					policy.Members[person.Email] = person.MemberId
				}
				continue
			}
			holderIds = slices.DeleteFunc(holderIds, func(holderId Id) bool { return holderId == person.MemberId })
			for _, email := range person.PolicyEmails {
				policy.Edits = append(policy.Edits, &AclPolicyEdit{Act: AclPolicyEditPersonRemove, Group: role.PolicyGroup, Email: email})
			}
		}
		if len(role.Rights) != 0 {
			if step := role.rightsStep(holderIds, addresses); !slices.Equal(step.MemberIds, role.HolderIds) {
				steps = append(steps, step)
			}
		}
	}
	switch {
	case len(policy.Edits) == 0:
		return steps, nil
	case gives:
		return append([]*DirectoryRolesStep{policy}, steps...), nil
	}
	return append(steps, policy), nil
}
