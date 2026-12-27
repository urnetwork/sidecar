// The ACL document's roles block: a network's own roles (DESIGN §7.5; DESIGN-UI TM6; owner decisions 1286, 1290), and
// the part of its block that each role's devices take their addresses from:
//
//	"roles": [
//	  {"id": "<16 random bytes>", "name": "Design", "group": "group:design", "tag": "tag:design",
//	   "range": "16.0/24", "directory": "group:design@example.com"},
//	  {"builtIn": "admin", "range": "24.0/24"}
//	]
//
//	order      a device takes its address by the first role it holds that has a range, so it is a list
//	own        an id, which stays when the role is renamed, a name, and at least one of the group whose people hold it
//	           and the tag whose devices do, each the document's own and in one role only
//	built in   one of DESIGN §7.5's roles, once, with a range, a directory's group, or both
//	range      <c>.<d>/<n>, the host bits of the network's /16, so that it stays when an admin renumbers: 18 to 28 bits,
//	           aligned, in the lower /17 beside the services' 0.0/24, no two overlapping
//	directory  the group at the company's sign-in provider that the role follows. Nobody gets the role by it, and
//	           somebody who leaves it loses the role where the log says so too (config_role_follow.go). Never Owner's
//	rights     none: what a role lets its people manage is a signed statement of the Owners and Admins (config_rights.go)
//
// Two readers that disagree on whether a document is valid split the log, so nothing here depends on a Unicode table of
// this Go version: the name's rule is a list of code points. Names that look alike are for the writer's plan to warn of.
//
// The block enters no row. It compiles under the team_roles feature alone, into AclLocalPolicy.Roles, by which
// teamBridgeAddressPolicy draws, holds and moves addresses. An address says nothing about who somebody is, since access goes
// by device.

package sidecar

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The block's bounds, format values that every reader holds alike.
const (
	AclRoleMaxCount         = 256
	AclRoleNameMaxByteCount = 256
	// A range's prefix length, the shortest and the longest.
	AclRoleRangeMinBits = 18
	AclRoleRangeMaxBits = 28
	// The size that a role's range is given room to grow to, where the block has it.
	aclRoleRangeGrowBits = 20
	// The lower half of the network's /16 ends before these host bits (D-BRIDGE-2).
	aclRoleHostEnd = 0x8000
)

// DESIGN §7.5's roles as the document names them.
var aclRoleBuiltIns = map[string]bridge.MemberRole{
	"owner": bridge.MemberRole_MEMBER_ROLE_OWNER, "admin": bridge.MemberRole_MEMBER_ROLE_ADMIN,
	"network_admin": bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN, "it_admin": bridge.MemberRole_MEMBER_ROLE_IT_ADMIN,
	"billing_admin": bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN, "auditor": bridge.MemberRole_MEMBER_ROLE_AUDITOR,
	"member": bridge.MemberRole_MEMBER_ROLE_MEMBER,
}

// One entry of roles, as the document writes it, empty for what it leaves out.
type AclOwnRole struct {
	Id        Id     `json:"id,omitzero"`
	Name      string `json:"name,omitempty"`
	Group     string `json:"group,omitempty"`
	Tag       string `json:"tag,omitempty"`
	Range     string `json:"range,omitempty"`
	Directory string `json:"directory,omitempty"`
	// A built-in role's name in place of the rest but Range and Directory.
	BuiltIn string `json:"built_in,omitempty"`
}

// The name a person knows the role by: its own, or a built-in role's.
func (self *AclOwnRole) shown() string {
	if self.BuiltIn != "" {
		return self.BuiltIn
	}
	return self.Name
}

// A role's host bits, first to last.
type aclRoleRange struct {
	first uint32
	last  uint32
}

// Whether the host bits lie in the range.
func (self aclRoleRange) has(hostBits uint32) bool {
	return self.first <= hostBits && hostBits <= self.last
}

// Whether the two ranges share a host.
func (self aclRoleRange) overlaps(other aclRoleRange) bool {
	return self.first <= other.last && other.first <= self.last
}

// One of the block's roles as this device compiled it: who holds it and where its devices sit.
type AclLocalRole struct {
	AclOwnRole
	// The members of its group.
	MemberIds []Id
	// Its tag's atom, zero for none.
	TagId Id
	// The built-in role, for one of those.
	role bridge.MemberRole
	// nil for none
	hosts *aclRoleRange
}

// A number of at most three digits with no sign, no space and no leading zero, so that a range has one text.
func aclRoleNumber(text string) (uint32, bool) {
	if text == "" || 3 < len(text) || text[0] == '0' && text != "0" {
		return 0, false
	}
	number := uint32(0)
	for _, digit := range []byte(text) {
		if digit < '0' || '9' < digit {
			return 0, false
		}
		number = number*10 + uint32(digit-'0')
	}
	return number, true
}

// The host bits that text names, by the file header's rule.
func parseAclRoleRange(text string) (aclRoleRange, error) {
	refusal := aclPolicyRefusal("not a role's range, <c>.<d>/<n>")
	octets, bitsText, found := strings.Cut(text, "/")
	cText, dText, dotted := strings.Cut(octets, ".")
	if !found || !dotted {
		return aclRoleRange{}, refusal
	}
	c, cOk := aclRoleNumber(cText)
	d, dOk := aclRoleNumber(dText)
	bits, bitsOk := aclRoleNumber(bitsText)
	if !cOk || !dOk || !bitsOk || 255 < c || 255 < d {
		return aclRoleRange{}, refusal
	}
	if bits < AclRoleRangeMinBits || AclRoleRangeMaxBits < bits {
		return aclRoleRange{}, aclPolicyRefusal("a role's range of a length outside 18 to 28 bits")
	}
	first, size := c<<8|d, uint32(1)<<(32-bits)
	switch {
	case first%size != 0:
		return aclRoleRange{}, aclPolicyRefusal("a role's range that doesn't begin at a multiple of its size")
	case aclRoleHostEnd < first+size:
		return aclRoleRange{}, aclPolicyRefusal("a role's range outside the lower half of the network's block")
	case first < 0x100:
		return aclRoleRange{}, aclPolicyRefusal("a role's range over the network's services at 0.0/24")
	}
	return aclRoleRange{first: first, last: first + size - 1}, nil
}

// The text of size host bits from first.
func aclRoleRangeText(first uint32, bits int) string {
	return strconv.Itoa(int(first>>8)) + "." + strconv.Itoa(int(first&0xff)) + "/" + strconv.Itoa(bits)
}

// No range of the length asked is left, or none can be that long.
var ErrAclRoleRangeNone = errors.New("no range of this size is free in the network's block")

// Whether a role's range may lie at hosts beside others: in the lower /17, past the services' /24, over none of them.
func (self aclRoleRange) fits(others []aclRoleRange) bool {
	return 0x100 <= self.first && self.last < aclRoleHostEnd && !slices.ContainsFunc(others, self.overlaps)
}

// The range of bits around hosts, or the first one in it where it is longer.
func (self aclRoleRange) around(bits int) aclRoleRange {
	size := uint32(1) << (32 - bits)
	first := self.first &^ (size - 1)
	return aclRoleRange{first: first, last: first + size - 1}
}

// The prefix length that a role's range of bits at hosts may grow to beside others, counted to aclRoleRangeGrowBits.
func (self aclRoleRange) growsTo(bits int, others []aclRoleRange) int {
	for aclRoleRangeGrowBits < bits && self.around(bits-1).fits(others) {
		bits -= 1
	}
	return bits
}

// The range of bits for a role beside others, as the document writes it, else ErrAclRoleRangeNone. own is the one that
// the role has, "" for none, and held counts the addresses in a range that are held or were in the last 30 days, nil for
// a caller that knows none.
//
//	another size   the range of that size around its own, where that is free, so that nobody who stands in it moves; of a
//	               smaller size the part of its own that most stand in
//	else           of the free ones where nobody stands, or where the fewest do, one with the most room to grow, the lowest
//	               of these: a device that stands there and has not the role moves out once addresses move, and a range that
//	               grows around its own moves nobody
func aclRoleRangeFree(others []*AclOwnRole, bits int, own string, held func(hosts aclRoleRange) int) (string, error) {
	if bits < AclRoleRangeMinBits || AclRoleRangeMaxBits < bits {
		return "", ErrAclRoleRangeNone
	}
	if held == nil {
		held = func(hosts aclRoleRange) int { return 0 }
	}
	ranges := []aclRoleRange{}
	for _, role := range others {
		if hosts, err := parseAclRoleRange(role.Range); err == nil {
			ranges = append(ranges, hosts)
		}
	}
	size := uint32(1) << (32 - bits)
	if stands, err := parseAclRoleRange(own); err == nil {
		chosen, chosenCount := stands.around(bits), -1
		for part := chosen; part.last <= stands.last; part.first, part.last = part.first+size, part.last+size {
			if count := held(part); chosenCount < count {
				chosen, chosenCount = part, count
			}
		}
		if chosen.fits(ranges) {
			return aclRoleRangeText(chosen.first, bits), nil
		}
	}
	chosen, chosenCount, chosenGrowsTo := aclRoleRange{}, -1, 0
	for first := uint32(0); first < aclRoleHostEnd; first += size {
		hosts := aclRoleRange{first: first, last: first + size - 1}
		if !hosts.fits(ranges) {
			continue
		}
		count, growsTo := held(hosts), hosts.growsTo(bits, ranges)
		if chosenCount < 0 || count < chosenCount || count == chosenCount && growsTo < chosenGrowsTo {
			chosen, chosenCount, chosenGrowsTo = hosts, count, growsTo
		}
	}
	if chosenCount < 0 {
		return "", ErrAclRoleRangeNone
	}
	return aclRoleRangeText(chosen.first, bits), nil
}

// The own roles that before names, that after no longer does, and that still give rights at state: their rights are taken
// first, or nobody would see them any more beside the role's name.
func aclRolesLeftWithRights(state *ConfigState, before *AclPolicy, after *AclPolicy) []Id {
	left := []Id{}
	for _, row := range state.RoleRights() {
		named := func(role *AclOwnRole) bool { return bytes.Equal(role.Id[:], row.GetRoleId()) }
		if row.GetRights() != 0 && slices.ContainsFunc(before.Roles, named) && !slices.ContainsFunc(after.Roles, named) {
			left = append(left, configIdOrZero(row.GetRoleId()))
		}
	}
	return left
}

// Whether a role's name may hold this code point: no control, no mark that turns text, none that shows nothing, so that
// two names which look the same are the writer's look-alikes at most, and not the one that a lone surrogate reads as.
// U+200C and U+200D are letters' own in some scripts.
func aclRoleNameTakes(point rune) bool {
	switch {
	case point <= 0x1f, 0x7f <= point && point <= 0x9f,
		point == 0x00ad, point == 0x034f, point == 0x061c, point == 0x115f, point == 0x1160, point == 0x17b4, point == 0x17b5,
		point == 0x180e, point == 0x200b, point == 0x200e, point == 0x200f,
		0x2028 <= point && point <= 0x202e, 0x2060 <= point && point <= 0x2069,
		point == 0x3164, point == 0xfeff, point == 0xffa0, 0xfff9 <= point && point <= 0xfffb, point == 0xfffd,
		0xe0000 <= point && point <= 0xe0fff:
		return false
	}
	return true
}

// A role's name: 1 to AclRoleNameMaxByteCount bytes of aclRoleNameTakes's code points, no space at either end.
func parseAclRoleName(text string) (string, error) {
	switch {
	case text == "" || AclRoleNameMaxByteCount < len(text):
		return "", aclPolicyRefusal("a role's name of no bytes, or of more than 256")
	case !utf8.ValidString(text) || strings.ContainsFunc(text, func(point rune) bool { return !aclRoleNameTakes(point) }):
		return "", aclPolicyRefusal("a role's name with a character that none may hold")
	case text[0] == ' ' || text[len(text)-1] == ' ':
		return "", aclPolicyRefusal("a role's name with a space at its end")
	}
	return text, nil
}

// A role's id from the policy's text, never zero.
func parseAclRoleId(text string) (Id, error) {
	id, err := ParseId(text)
	if err != nil || id == (Id{}) {
		return Id{}, aclPolicyRefusal("not a role's id")
	}
	return id, nil
}

// A group's selector, a provider's or the document's own as directory asks.
func parseAclRoleGroup(directory bool) func(text string) (string, error) {
	return func(text string) (string, error) {
		group, err := parseAclSelector(text, aclPositionSrc)
		if err != nil {
			return "", err
		}
		if group.Kind != AclSelectorGroup || strings.Contains(group.Name, "@") != directory {
			if directory {
				return "", aclPolicyRefusal("a role's directory that is not group:<name>@<domain>")
			}
			return "", aclPolicyRefusal("a role's group that is not the document's own")
		}
		return group.String(), nil
	}
}

// A tag's selector. The tags that mean something by themselves are no role's: a member's agents' (§8.5's R-ACL-3), the mail
// indexer's and the enclaves'.
func parseAclRoleTag(text string) (string, error) {
	tag, err := parseAclSelector(text, aclPositionSrc)
	if err != nil {
		return "", err
	}
	if tag.Kind != AclSelectorTag || tag.Name == "sidecar" || aclImplicitTagReservedName(tag.Name) {
		return "", aclPolicyRefusal("a tag that no role can have")
	}
	return tag.String(), nil
}

// roles, each entry by itself. checkRoles does what takes the others or the rest of the document.
func (self *aclPolicyReader) readRoles() ([]*AclOwnRole, error) {
	roles := []*AclOwnRole{}
	err := self.readArray(func() error {
		if AclRoleMaxCount <= len(roles) {
			return self.refuse(aclPolicyRefusal("more than 256 roles"))
		}
		role := &AclOwnRole{}
		text := func(value *string, parse func(text string) (string, error)) func() error {
			return func() (err error) {
				*value, err = aclPolicyRead(self, parse)
				return err
			}
		}
		err := self.readFields(func(key string) func() error {
			switch key {
			case "id":
				return func() (err error) {
					role.Id, err = aclPolicyRead(self, parseAclRoleId)
					return err
				}
			case "name":
				return text(&role.Name, parseAclRoleName)
			case "group":
				return text(&role.Group, parseAclRoleGroup(false))
			case "tag":
				return text(&role.Tag, parseAclRoleTag)
			case "range":
				return text(&role.Range, func(text string) (string, error) {
					_, err := parseAclRoleRange(text)
					return text, err
				})
			case "directory":
				return text(&role.Directory, parseAclRoleGroup(true))
			case "builtIn":
				return text(&role.BuiltIn, func(text string) (string, error) {
					if _, found := aclRoleBuiltIns[text]; !found {
						// a later release may have more of them, so the log holds here (owner decision 1247)
						return "", aclPolicyUnknown("not a built-in role that this release knows")
					}
					return text, nil
				})
			}
			return nil
		})
		if err != nil {
			return err
		}
		// no field reads as empty, so an empty one was left out
		switch rest := (AclOwnRole{BuiltIn: role.BuiltIn, Range: role.Range, Directory: role.Directory}); {
		case role.BuiltIn != "" && (*role != rest || role.Range == "" && role.Directory == ""):
			return self.refuse(aclPolicyRefusal("a built-in role takes a range, a directory's group, and nothing else"))
		case role.BuiltIn != "" && role.Directory != "" && !ConfigRoleCanFollow(aclRoleBuiltIns[role.BuiltIn]):
			return self.refuse(aclPolicyRefusal("a built-in role that follows no directory's group"))
		case role.BuiltIn == "" && (role.Id == (Id{}) || role.Name == ""):
			return self.refuse(aclPolicyRefusal("a role with no id or no name"))
		case role.BuiltIn == "" && role.Group == "" && role.Tag == "":
			return self.refuse(aclPolicyRefusal("a role of no group and no tag"))
		case role.BuiltIn == "" && role.Directory != "" && role.Group == "":
			return self.refuse(aclPolicyRefusal("a role with a directory's group and none of its own"))
		}
		roles = append(roles, role)
		return nil
	})
	return roles, err
}

// What two roles may not both have, and that each group and tag has an entry of its own in the document.
func (self *AclPolicy) checkRoles() error {
	refuse := func(i int, field string, reason string) error {
		return fmt.Errorf("roles[%d].%s: %w", i, field, aclPolicyRefusal(reason))
	}
	type held struct {
		field string
		value string
	}
	seen := map[held]bool{}
	ranges := []aclRoleRange{}
	for i, role := range self.Roles {
		for _, one := range []held{{field: "id", value: string(role.Id.Bytes())}, {field: "name", value: role.Name}, {field: "group", value: role.Group}, {field: "tag", value: role.Tag},
			{field: "directory", value: role.Directory}, {field: "builtIn", value: role.BuiltIn}} {
			if one.value == "" || one.field == "id" && role.Id == (Id{}) {
				continue
			}
			if seen[one] {
				return refuse(i, one.field, "another role has it")
			}
			seen[one] = true
		}
		if role.Range != "" {
			hosts, err := parseAclRoleRange(role.Range)
			if err != nil {
				return err
			}
			if slices.ContainsFunc(ranges, hosts.overlaps) {
				return refuse(i, "range", "it overlaps another role's")
			}
			ranges = append(ranges, hosts)
		}
		if role.Group != "" && !slices.ContainsFunc(self.Groups, func(group AclGroup) bool { return group.Group.String() == role.Group }) {
			return refuse(i, "group", "a group that groups does not hold")
		}
		if role.Tag != "" && !slices.ContainsFunc(self.TagOwners, func(tag AclTagOwner) bool { return tag.Tag.String() == role.Tag }) {
			return refuse(i, "tag", "a tag that tagOwners does not hold")
		}
	}
	return nil
}

// Compiles the block into the local policy, under the team_roles feature: a head naming one while it is off compiles in
// no reader. Its groups and tags have their atoms already, since the document declares them.
func (self *aclCompiler) compileRoles() error {
	if !self.hasDocument || self.policy.Roles == nil {
		return nil
	}
	if self.input.AuthFeatures&AuthFeatureTeamRoles == 0 {
		return aclCompileRefusal("a roles block while the network's team_roles feature is off")
	}
	for i, own := range self.policy.Roles {
		role := AclLocalRole{AclOwnRole: *own, role: aclRoleBuiltIns[own.BuiltIn]}
		if role.Range != "" {
			hosts, err := parseAclRoleRange(role.Range)
			if err != nil {
				return fmt.Errorf("roles[%d].range: %w", i, err)
			}
			role.hosts = &hosts
		}
		for _, group := range self.policy.Groups {
			if group.Group.String() != role.Group {
				continue
			}
			for _, person := range group.Members {
				if memberId, found := self.memberIds[person.Name]; found && !slices.Contains(role.MemberIds, memberId) {
					role.MemberIds = append(role.MemberIds, memberId)
				}
			}
		}
		if role.Tag != "" {
			role.TagId = self.tagIds[strings.TrimPrefix(role.Tag, "tag:")]
		}
		self.local.Roles = append(self.local.Roles, role)
	}
	return nil
}

// Whether the device of row holds the role: its member in the role's group or with the built-in role, or its tag.
func (self *AclLocalRole) holds(state *ConfigState, row *bridge.SidecarRow) bool {
	if memberId, untagged := configRowMember(row); untagged {
		if self.BuiltIn != "" {
			return state.Member(memberId).GetRole() == self.role
		}
		return state.Member(memberId) != nil && slices.Contains(self.MemberIds, memberId)
	}
	return self.TagId != (Id{}) && slices.ContainsFunc(row.GetTagIds(), func(tagBytes []byte) bool { return bytes.Equal(tagBytes, self.TagId[:]) })
}

// The role whose range sidecarId's device draws from at state: the first own role it holds that has one, else its
// built-in role's. Nil for none.
func aclRoleOfDevice(state *ConfigState, roles []AclLocalRole, sidecarId Id) *AclLocalRole {
	row := state.SidecarRow(sidecarId)
	if row == nil {
		return nil
	}
	for _, builtIn := range []bool{false, true} {
		for i := range roles {
			if role := &roles[i]; role.hosts != nil && (role.BuiltIn != "") == builtIn && role.holds(state, row) {
				return role
			}
		}
	}
	return nil
}
