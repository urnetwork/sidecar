//go:build !ios_extension

// A Team's own roles beside the seven built-in ones (§7.5, §8.5, §17.4; owner decisions 909, 911): the signed record of
// each, ServiceSettings.team_roles, and the IPv4 range it holds, as pure functions over a config head's settings.
//
//	record    what the policy document cannot hold beside the group:, tag: and rules a role compiles to
//	          (acl_team_role_edit.go): its id, its name, which group and which tag are its own, its range and the built-in
//	          role whose management rights its people are given. It rides the ServiceSettings an Owner's or Admin's device
//	          signs, which only devices read, so no server knows a role
//	order     the rows stand in the order an admin gave them, a new role last. A device's first role is the first row
//	          that is its: an untagged device's by its person's groups, a tagged device's by its tags
//	range     a /24 to a /20, aligned, of the block's lower /17 and past <block>.0.0/24, which stays the services'; no
//	          two roles' overlap. It is kept by its host half, so it stays where it is when an admin cycles the block
//	reading   TeamRolesOf takes the rows in order and leaves out each that breaks a rule against the rows before it, so
//	          every reader of one head holds the same roles, and none refuses a head for them: a reader from before the
//	          field, which cannot judge it, stays on the same base as a newer one. Writers refuse such a row in words
//	claim     a device that holds no address yet draws a free one in its first role's range, a full range holding it
//	          unaddressed until an admin grows it; one with no role draws past every role's range (bridge_address_policy.go).
//	          A device that holds one moves with its first role once the network turned moves on
//	          (bridge_address_move.go), and keeps it until then
//
// Nothing here creates, derives or unwraps a key, so nothing calls testHookSecret.

package sidecar

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The role's name, group or tag cannot be a role's, or another role or the team's own rules hold it.
	ErrTeamRoleName = errors.New("that name cannot be the role's")
	// The range cannot be a role's: its size, where it lies, or another role's range in it.
	ErrTeamRoleRange = errors.New("that range cannot be the role's")
	// Every address of the role's range is held, or a tombstone of one released within 30 days.
	ErrTeamRoleRangeFull = errors.New("the role's range is full")
	// The team has no role of that name.
	ErrTeamRoleUnknown = errors.New("the team has no such role")
)

// The bounds of a role's range (§17.4's Role ranges row). A value every reader holds a row to, not a deployment's.
type TeamRoleSettings struct {
	// The prefix length a range takes where an admin names none, 24, and the most and fewest addresses one may hold:
	// lengths 20 to 24.
	RangeDefaultLength uint32
	RangeMinLength     uint32
	RangeMaxLength     uint32
	// A name's bytes: a tag's bound (§7.7).
	NameMaxByteCount int
}

// The format's values, a fresh value each call.
func DefaultTeamRoleSettings() *TeamRoleSettings {
	return &TeamRoleSettings{RangeDefaultLength: 24, RangeMinLength: 20, RangeMaxLength: 24, NameMaxByteCount: aclTagMaxByteCount}
}

// A role's IPv4 range by its host half: the low 16 bits of its first address, and its prefix length.
type TeamRoleRange struct {
	HostBits uint32
	Length   uint32
}

// The last address of the range, by its host half.
func (self TeamRoleRange) last() uint32 {
	return self.HostBits | (^bridgePrefixMask(self.Length) & 0xffff)
}

// Whether the range holds an address with these host bits.
func (self TeamRoleRange) Contains(hostBits uint32) bool {
	return self.HostBits <= hostBits && hostBits <= self.last()
}

// Whether the two ranges share an address.
func (self TeamRoleRange) Overlaps(other TeamRoleRange) bool {
	return self.HostBits <= other.last() && other.HostBits <= self.last()
}

// How many devices the range holds: every address but x.y.z.0 and x.y.z.255.
func (self TeamRoleRange) HostCount() int {
	return int((self.last()-self.HostBits+1)>>8) * 254
}

// The range in a network's block.
func (self TeamRoleRange) Prefix(block *bridge.BridgeIpv4Prefix) netip.Prefix {
	return netip.PrefixFrom(bridgeAddressOf(block.GetAddress()&0xffff0000|self.HostBits), int(self.Length))
}

// Whether the range alone is one a role may hold: its size, its alignment, and inside the lower /17 past the services'
// /24. ErrTeamRoleRange otherwise, in words.
func (self TeamRoleRange) check(settings *TeamRoleSettings) error {
	switch {
	case self.Length < settings.RangeMinLength || settings.RangeMaxLength < self.Length:
		return fmt.Errorf("%w: a range is a /%d to a /%d", ErrTeamRoleRange, settings.RangeMaxLength, settings.RangeMinLength)
	case 0xffff < self.HostBits || self.HostBits&^bridgePrefixMask(self.Length) != 0:
		return fmt.Errorf("%w: its first address is not a /%d's", ErrTeamRoleRange, self.Length)
	case bridgeUpperHostBits <= self.HostBits:
		return fmt.Errorf("%w: a range lies in the lower half of the network's block, which hosts stand in", ErrTeamRoleRange)
	case self.HostBits <= 0xff:
		return fmt.Errorf("%w: the block's first /24 is the services'", ErrTeamRoleRange)
	}
	return nil
}

// Whether the range may stand beside roles, none of which is the one it is for. ErrTeamRoleRange otherwise, naming the
// role it runs into.
func (self TeamRoleRange) checkBeside(roles []*TeamRole, settings *TeamRoleSettings) error {
	if err := self.check(settings); err != nil {
		return err
	}
	for _, role := range roles {
		if self.Overlaps(role.Range) {
			return fmt.Errorf("%w: it runs into the range of the role %s", ErrTeamRoleRange, role.Name)
		}
	}
	return nil
}

// One of a Team's own roles as every reader of its head holds it.
type TeamRole struct {
	RoleId Id
	Name   string
	// group:<Group>, its people, and tag:<Tag>, its devices.
	Group string
	Tag   string
	Range TeamRoleRange
	// The built-in role whose management rights its people are given, each by that role's own signed change (§7.5);
	// MEMBER_ROLE_UNSPECIFIED for network access alone.
	ManagementRole bridge.MemberRole
}

// The role's selectors in the policy document: its people and its devices.
func (self *TeamRole) selectors() []AclSelector {
	return []AclSelector{{Kind: AclSelectorGroup, Name: self.Group}, {Kind: AclSelectorTag, Name: self.Tag}}
}

// The role as its record holds it.
func (self *TeamRole) wire() *protocol.TeamRole {
	return &protocol.TeamRole{
		RoleId: self.RoleId.Bytes(), Name: self.Name, Group: self.Group, Tag: self.Tag,
		RangeHostBits: self.Range.HostBits, RangeLength: self.Range.Length, ManagementRole: self.ManagementRole,
	}
}

// Whether text is a role's name or tag: a tag of §7.7 that starts and ends with a letter or a digit.
func teamRoleNameValid(text string, settings *TeamRoleSettings) bool {
	return len(text) <= settings.NameMaxByteCount && aclIsName(text, "-")
}

// The tags no role may take, since each means something of its own: a member's agents' (§8.5's R-ACL-3), the enclaves'
// (§7.7) and the mail indexers', whose devices read the network's mail settings and deposit into its mailboxes by the
// kind default alone, with no rule that says so (§8.5).
func teamRoleTagReserved(tag string) bool {
	return tag == "sidecar" || aclImplicitTagReservedName(tag)
}

// Whether the role may stand beside roles, none of which is itself: the names, then the range. An error in words for the
// first rule it breaks.
func (self *TeamRole) checkBeside(roles []*TeamRole, settings *TeamRoleSettings) error {
	if self.RoleId == (Id{}) {
		return fmt.Errorf("%w: it has no id", ErrTeamRoleName)
	}
	if !teamRoleNameValid(self.Name, settings) || !teamRoleNameValid(self.Tag, settings) {
		return fmt.Errorf("%w: a name is 1 to %d lowercase letters, digits and hyphens, a hyphen neither first nor last",
			ErrTeamRoleName, settings.NameMaxByteCount)
	}
	if _, builtIn := ParseMemberRole(strings.ReplaceAll(self.Name, "-", "_")); builtIn {
		return fmt.Errorf("%w: %s is one of the seven built-in roles", ErrTeamRoleName, self.Name)
	}
	if teamRoleTagReserved(self.Tag) {
		return fmt.Errorf("%w: tag:%s has a meaning of its own", ErrTeamRoleName, self.Tag)
	}
	if selector, err := parseAclSelector("group:"+self.Group, aclPositionSrc); err != nil || selector.Name != self.Group {
		return fmt.Errorf("%w: its group is <name>, or an identity provider's <name>@<domain>", ErrTeamRoleName)
	}
	if _, known := bridge.MemberRole_name[int32(self.ManagementRole)]; !known || self.ManagementRole == bridge.MemberRole_MEMBER_ROLE_MEMBER {
		return fmt.Errorf("%w: its management rights are those of a built-in role that has some", ErrTeamRoleName)
	}
	for _, role := range roles {
		switch {
		case role.RoleId == self.RoleId || role.Name == self.Name:
			return fmt.Errorf("%w: the team has a role %s", ErrTeamRoleName, role.Name)
		case role.Group == self.Group:
			return fmt.Errorf("%w: group:%s is the role %s's", ErrTeamRoleName, role.Group, role.Name)
		case role.Tag == self.Tag:
			return fmt.Errorf("%w: tag:%s is the role %s's", ErrTeamRoleName, role.Tag, role.Name)
		}
	}
	return self.Range.checkBeside(roles, settings)
}

// A record as a role, unchecked.
func teamRoleOf(row *protocol.TeamRole) *TeamRole {
	role := &TeamRole{
		Name: row.GetName(), Group: row.GetGroup(), Tag: row.GetTag(),
		Range: TeamRoleRange{HostBits: row.GetRangeHostBits(), Length: row.GetRangeLength()}, ManagementRole: row.GetManagementRole(),
	}
	if roleId, err := IdFromBytes(row.GetRoleId()); err == nil {
		role.RoleId = roleId
	}
	return role
}

// The Team's own roles a head's settings hold, in their order, each that breaks a rule against those before it left out
// (the file header's reading row). None for no settings.
func TeamRolesOf(settings *protocol.ServiceSettings) []*TeamRole {
	roles, _ := teamRoleRowsOf(settings)
	return roles
}

// TeamRolesOf's roles, each with its row of settings.
func teamRoleRowsOf(settings *protocol.ServiceSettings) ([]*TeamRole, []*protocol.TeamRole) {
	roles, rows := []*TeamRole{}, []*protocol.TeamRole{}
	for _, row := range settings.GetTeamRoles() {
		role := teamRoleOf(row)
		if role.checkBeside(roles, DefaultTeamRoleSettings()) == nil {
			roles, rows = append(roles, role), append(rows, row)
		}
	}
	return roles, rows
}

// The role named name, nil for none.
func teamRoleNamed(roles []*TeamRole, name string) *TeamRole {
	index := slices.IndexFunc(roles, func(role *TeamRole) bool { return role.Name == name })
	if index < 0 {
		return nil
	}
	return roles[index]
}

// How large the range may grow around its devices beside roles, none of which is the one it is for: the shortest length
// of a range that holds it and still may stand there, its own where none does.
func (self TeamRoleRange) growsTo(roles []*TeamRole, settings *TeamRoleSettings) uint32 {
	grown := self
	for settings.RangeMinLength < grown.Length {
		around := TeamRoleRange{HostBits: self.HostBits & bridgePrefixMask(grown.Length-1), Length: grown.Length - 1}
		if around.checkBeside(roles, settings) != nil {
			break
		}
		grown = around
	}
	return grown.Length
}

// A range of the length asked for a new role beside roles: of those that no role's overlaps and where nobody stands yet,
// else where the fewest do, one that may grow the most, the lowest of these; held counts the addresses in a range that
// are held or tombstones. A full range only grows around the devices that stand in it (§17.4), and ranges side by side
// from the services' /24 on, as the lowest free ones would lie, never could. A device that stands in the range already and
// is none of the role's moves out once the network's addresses move (bridge_address_move.go), and keeps its address until
// then. ErrTeamRoleRange where no room is left, or for a length no role may hold.
func chooseTeamRoleRange(length uint32, roles []*TeamRole, held func(TeamRoleRange) int) (TeamRoleRange, error) {
	settings := DefaultTeamRoleSettings()
	if length < settings.RangeMinLength || settings.RangeMaxLength < length {
		return TeamRoleRange{}, TeamRoleRange{Length: length}.check(settings)
	}
	chosen, chosenCount, chosenGrowsTo := TeamRoleRange{}, -1, uint32(0)
	size := uint32(1) << (32 - length)
	for hostBits := size; hostBits < bridgeUpperHostBits; hostBits += size {
		candidate := TeamRoleRange{HostBits: hostBits, Length: length}
		if candidate.checkBeside(roles, settings) != nil {
			continue
		}
		count, growsTo := held(candidate), candidate.growsTo(roles, settings)
		if chosenCount < 0 || count < chosenCount || count == chosenCount && growsTo < chosenGrowsTo {
			chosen, chosenCount, chosenGrowsTo = candidate, count, growsTo
		}
		if count == 0 && growsTo == settings.RangeMinLength {
			break
		}
	}
	if chosenCount < 0 {
		return TeamRoleRange{}, fmt.Errorf("%w: no /%d is left in the network's block beside the other roles'", ErrTeamRoleRange, length)
	}
	return chosen, nil
}

// Each role's group and tag atoms as a head's tables hold them, zero for a name no table holds.
type teamRoleAtoms struct {
	role    *TeamRole
	groupId Id
	tagId   Id
}

// The roles of head's settings with their atoms.
func teamRoleAtomsOf(head *ConfigHead) ([]*teamRoleAtoms, error) {
	if head == nil {
		return nil, nil
	}
	settings, _, err := head.ServiceSettings()
	if err != nil {
		return nil, err
	}
	roles := TeamRolesOf(settings)
	if len(roles) == 0 {
		return nil, nil
	}
	tags, groups := &protocol.ConfigAtomTable{}, &protocol.ConfigAtomTable{}
	for path, table := range map[string]*protocol.ConfigAtomTable{ConfigHeadTagsPath: tags, ConfigHeadGroupsPath: groups} {
		data, err := head.fileBytes(path)
		if err != nil {
			return nil, err
		}
		if err := proto.Unmarshal(data, table); err != nil {
			return nil, fmt.Errorf("%w: the head's %s file", ErrConfigHeadMalformed, path)
		}
	}
	atomOf := func(table *protocol.ConfigAtomTable, name string) Id {
		for _, atom := range table.GetAtoms() {
			if atom.GetName() == name {
				if atomId, err := IdFromBytes(atom.GetAtomId()); err == nil {
					return atomId
				}
			}
		}
		return Id{}
	}
	atoms := make([]*teamRoleAtoms, 0, len(roles))
	for _, role := range roles {
		atoms = append(atoms, &teamRoleAtoms{role: role, groupId: atomOf(groups, role.Group), tagId: atomOf(tags, role.Tag)})
	}
	return atoms, nil
}

// Whether the role is sidecarId's at now, by the acl state: an untagged device's by its person's groups, a tagged one's
// by its tags.
func (self *teamRoleAtoms) holds(acl *AclState, sidecarId Id, now time.Time) bool {
	subject := AclSubject{Kind: AclSubjectSidecar, Id: sidecarId}
	return (self.groupId != (Id{}) && acl.SubjectHoldsAtom(subject, self.groupId, now)) ||
		(self.tagId != (Id{}) && acl.SubjectHoldsAtom(subject, self.tagId, now))
}

// The first of roles that is sidecarId's, nil for a device with none of them.
func teamFirstRole(roles []*teamRoleAtoms, acl *AclState, sidecarId Id, now time.Time) *TeamRole {
	for _, atoms := range roles {
		if atoms.holds(acl, sidecarId, now) {
			return atoms.role
		}
	}
	return nil
}
