// ur acl role: a Team's own roles (DESIGN.md §7.5; DESIGN-UI TM5, TM6; owner decisions 1286, 1290). A role has two halves,
// saved apart: what it's called, its group, tag and addresses are an entry of the access policy, changed here as a rule
// is (acl_change.go); what its people may manage is a statement of the Team's Owners and Admins (cmd_acl_role_rights.go).
//
//	ur acl role [list]           the roles: the Team's own, then the seven built in, with who holds each
//	ur acl role show <role>      one role: its people, devices, what key let a server in, addresses, rules and rights
//	ur acl role add <name>       a new role of the group and the tag that are named, made if they aren't there. With neither,
//	                             of a group by the role's name. --range=22 takes the next free 1,024 addresses
//	ur acl role rename, range    its name; its addresses, "none" for none. A built-in role takes a range too
//	ur acl role remove           the role alone. Its group with its people, and its tag, stay in the rules
//
// A role is named by its name or its id. Where two names look alike, only the id names one, since the name is whatever
// somebody who edits the rules wrote.

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

var _ = registerUrAclPart(&urAclPart{
	word: "role",
	usage: []string{
		"  ur acl role [list] [--network=<network>]",
		"  ur acl role show <role> [--network=<network>]",
		"  ur acl role add <name> [--group=<group>] [--tag=<tag>] [--range=<range>] [--network=<network>]",
		"  ur acl role rename <role> <name> [--network=<network>]",
		"  ur acl role range <role> <range> [--network=<network>]",
		"  ur acl role remove <role> [--network=<network>]",
		"  ur acl role rights <role> [--right=<right>]... [--member=<member>]... [--none] [--network=<network>] [--device]",
	},
	run: runUrAclRole,
})

// The role that text names: an own role's id or name, or a built-in role's name.
func urAclRoleOf(access *sidecar.TeamAccess, text string) (*sidecar.TeamAccessRole, error) {
	id := strings.TrimPrefix(strings.ToLower(text), "role:")
	alike := []*sidecar.TeamAccessRole{}
	for _, role := range access.Roles {
		switch role.Kind {
		case sidecar.TeamAccessRoleOwn:
			if role.RoleId != nil && sidecar.ToolIdNames(id, *role.RoleId) {
				return role, nil
			}
			if urAclLooksLike(role.Name, text) {
				alike = append(alike, role)
			}
		case sidecar.TeamAccessRoleBuiltIn:
			if urAclLooksLike(strings.ReplaceAll(role.Name, "_", " "), strings.ReplaceAll(text, "_", " ")) {
				alike = append(alike, role)
			}
		}
	}
	switch len(alike) {
	case 0:
		return nil, fmt.Errorf("no role %s: ur acl role lists them", sidecar.ApprovalPrintable(text))
	case 1:
		return alike[0], nil
	}
	return nil, fmt.Errorf("more than one role is called %s. Name it by its id, as ur acl role prints it", sidecar.ApprovalPrintable(text))
}

// Whether a person could take one name for the other: the same letters and digits, however they are spaced or cased.
func urAclLooksLike(a string, b string) bool {
	plain := func(text string) string {
		return strings.Map(func(r rune) rune {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				return r
			}
			return -1
		}, text)
	}
	if plain(a) == "" || plain(b) == "" {
		return a == b
	}
	return strings.EqualFold(plain(a), plain(b))
}

// The own role that text names, which alone is renamed, removed or given rights.
func urAclOwnRoleOf(access *sidecar.TeamAccess, text string) (*sidecar.TeamAccessRole, error) {
	role, err := urAclRoleOf(access, text)
	if err != nil {
		return nil, err
	}
	if role.Kind != sidecar.TeamAccessRoleOwn || role.RoleId == nil {
		return nil, fmt.Errorf("%s is a built-in role, which stays as it is", urTeamRoleText(role.Name))
	}
	return role, nil
}

// A role as ur names it: an own one with its id.
func urAclRoleText(role *sidecar.TeamAccessRole) string {
	if role.Kind == sidecar.TeamAccessRoleOwn && role.RoleId != nil {
		return fmt.Sprintf("%s (%s)", role.Name, role.RoleId)
	}
	return urTeamRoleText(role.Name)
}

// The group's name that a role gets from its own: small letters and digits, the rest as hyphens. Empty for a name with
// neither.
func urAclRoleSlug(name string) string {
	words := strings.FieldsFunc(strings.ToLower(name), func(r rune) bool { return !('a' <= r && r <= 'z' || '0' <= r && r <= '9') })
	return strings.Join(words, "-")
}

// The range of addresses that text asks for: 22 or /22 for the next free one of that size, 16.0/22 for that one, none.
func parseUrAclRange(text string) (string, error) {
	if text == "" || text == urAclNone {
		return "", nil
	}
	if strings.Contains(text, ".") {
		// the core judges it
		return text, nil
	}
	bits, err := strconv.Atoi(strings.TrimPrefix(text, "/"))
	if err != nil || bits < 18 || 28 < bits {
		return "", fmt.Errorf("a range is a size from 18 to 28, a range such as 16.0/22, or none: %q", text)
	}
	return "/" + strconv.Itoa(bits), nil
}

// ur acl role.
func runUrAclRole(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	access, err := cli.teamAccess(ctx, network)
	if err != nil {
		return err
	}
	change := &urAclChange{network: network, access: access, question: "sign and save this role?"}
	edit := &sidecar.AclPolicyEdit{}
	switch named := urOptionString(options, "<role>"); {
	case urOptionBool(options, "show"):
		role, err := urAclRoleOf(access, named)
		if err != nil {
			return err
		}
		cli.printAclRole(access, role)
		return nil
	case urOptionBool(options, "rights"):
		role, err := urAclOwnRoleOf(access, named)
		if err != nil {
			return err
		}
		return runUrAclRoleRights(ctx, cli, access, role, options)
	case urOptionBool(options, "add"):
		if edit.Role, err = urAclNewRole(access, options); err != nil {
			return err
		}
		edit.Act = sidecar.AclPolicyEditRoleAdd
	case urOptionBool(options, "rename"):
		role, err := urAclOwnRoleOf(access, named)
		if err != nil {
			return err
		}
		if edit.Role, err = urAclRoleEntry(role, urOptionString(options, "<name>")); err != nil {
			return err
		}
		if err := urAclNameFree(access, edit.Role.Name, role); err != nil {
			return err
		}
		edit.Act, edit.RoleId = sidecar.AclPolicyEditRoleSet, role.RoleId
	case urOptionBool(options, "range"):
		role, err := urAclRoleOf(access, named)
		if err != nil {
			return err
		}
		addresses, err := parseUrAclRange(urOptionString(options, "<range>"))
		if err != nil {
			return err
		}
		if role.Kind == sidecar.TeamAccessRoleOwn {
			// an own role's range is a part of its entry, which is saved whole
			if edit.Role, err = urAclRoleEntry(role, role.Name); err != nil {
				return err
			}
			edit.Act, edit.RoleId, edit.Role.Range = sidecar.AclPolicyEditRoleSet, role.RoleId, addresses
		} else {
			edit.Act, edit.BuiltIn, edit.Range = sidecar.AclPolicyEditRoleRange, role.Name, addresses
		}
	case urOptionBool(options, "remove"):
		role, err := urAclOwnRoleOf(access, named)
		if err != nil {
			return err
		}
		edit.Act, edit.RoleId = sidecar.AclPolicyEditRoleRemove, role.RoleId
		change.question = "sign and save the rules without this role?"
		cli.printf("%s\n", sidecar.ApprovalPrintable("Remove the role "+urAclRoleText(role)+". Its group, its tag and the rules that name them stay."))
	default:
		cli.printAclRoles(access)
		return nil
	}
	if !access.HasDocument {
		return urAclEditError(sidecar.ErrAclPolicyEditNoDocument)
	}
	change.edits = []*sidecar.AclPolicyEdit{edit}
	return cli.changeAcl(ctx, change)
}

// Refuses a name that people could take for another role's.
func urAclNameFree(access *sidecar.TeamAccess, name string, self *sidecar.TeamAccessRole) error {
	for _, role := range access.Roles {
		if role == self || role.Kind != sidecar.TeamAccessRoleOwn && role.Kind != sidecar.TeamAccessRoleBuiltIn {
			continue
		}
		if urAclLooksLike(strings.ReplaceAll(role.Name, "_", " "), name) {
			return fmt.Errorf("a role is called that already: %s", sidecar.ApprovalPrintable(urAclRoleText(role)))
		}
	}
	return nil
}

// The role that ur acl role add makes.
func urAclNewRole(access *sidecar.TeamAccess, options docopt.Opts) (*sidecar.AclOwnRole, error) {
	// drawn here, so the plan and the save are of one document
	role := &sidecar.AclOwnRole{Id: sidecar.NewId(), Name: strings.TrimSpace(urOptionString(options, "<name>"))}
	if err := urAclNameFree(access, role.Name, nil); err != nil {
		return nil, err
	}
	if group := urOptionString(options, "--group"); group != "" {
		role.Group = urAclGroupOf(group)
	}
	if tag := urOptionString(options, "--tag"); tag != "" {
		role.Tag = "tag:" + strings.TrimPrefix(tag, "tag:")
	}
	if role.Group == "" && role.Tag == "" {
		slug := urAclRoleSlug(role.Name)
		if slug == "" {
			return nil, errors.New("this name gives no group's name. Say which group the role is made of: --group=<group>")
		}
		role.Group = urAclGroupOf(slug)
	}
	for _, other := range access.Roles {
		if other.Kind == sidecar.TeamAccessRoleOwn && (role.Group != "" && other.Group == role.Group || role.Tag != "" && other.Tag == role.Tag) {
			return nil, fmt.Errorf("the role %s is made of this group or tag already", sidecar.ApprovalPrintable(urAclRoleText(other)))
		}
	}
	var err error
	role.Range, err = parseUrAclRange(urOptionString(options, "--range"))
	return role, err
}

// role's entry in the policy under a new name.
func urAclRoleEntry(role *sidecar.TeamAccessRole, name string) (*sidecar.AclOwnRole, error) {
	if name = strings.TrimSpace(name); name == "" {
		return nil, errors.New("a role needs a name")
	}
	return &sidecar.AclOwnRole{Id: *role.RoleId, Name: name, Group: role.Group, Tag: role.Tag, Range: role.Range, Directory: role.DirectoryGroup}, nil
}

// The signed rights of role, nil for none.
func urAclRightsOf(access *sidecar.TeamAccess, role *sidecar.TeamAccessRole) *sidecar.TeamAccessRoleRights {
	for _, rights := range access.RoleRights {
		if role.RoleId != nil && rights.RoleId == *role.RoleId && len(rights.Rights) != 0 {
			return rights
		}
	}
	return nil
}

// ur acl role list.
func (self *urCli) printAclRoles(access *sidecar.TeamAccess) {
	own := false
	for _, kind := range []string{sidecar.TeamAccessRoleOwn, sidecar.TeamAccessRoleBuiltIn} {
		for _, role := range access.Roles {
			if role.Kind != kind {
				continue
			}
			people := fmt.Sprintf("%d people", len(role.People))
			if len(role.People) == 1 {
				people = "1 person"
			}
			line := fmt.Sprintf("%s  %s, %s", urAclRoleText(role), people, urAclCountText(len(role.DeviceIds), "device"))
			if role.Range != "" {
				line += ", addresses " + role.Range
			}
			if rights := urAclRightsOf(access, role); rights != nil {
				line += ", rights: " + strings.Join(rights.Rights, ", ")
			}
			own = own || kind == sidecar.TeamAccessRoleOwn
			self.printf("%s\n", sidecar.ApprovalPrintable(line))
		}
	}
	self.printAclAddressMoves(newUrTeamNames(access, nil), access.AddressMoves, false)
	switch {
	case own:
	case access.OwnRolesOn:
		self.printf("This team has no role of its own yet: ur acl role add <name>\n")
	default:
		self.printf("Roles of your own are off in this team. An Owner or Admin turns them on: ur admin settings --feature=team_roles\n")
	}
}

// ur acl role show.
func (self *urCli) printAclRole(access *sidecar.TeamAccess, role *sidecar.TeamAccessRole) {
	names := newUrTeamNames(access, nil)
	say := func(format string, args ...any) {
		self.printf("%s\n", sidecar.ApprovalPrintable(fmt.Sprintf(format, args...)))
	}
	say("%s", urAclRoleText(role))
	if role.Group != "" {
		say("  group: %s", role.Group)
	}
	if role.Tag != "" {
		say("  tag: %s", role.Tag)
	}
	if role.Range != "" {
		say("  addresses: %s. An address alone proves no role", role.Range)
	}
	rights := urAclRightsOf(access, role)
	switch {
	case rights != nil:
		for _, right := range rights.Rights {
			say("  may %s", urTeamRightText(right))
		}
	case role.Kind == sidecar.TeamAccessRoleOwn:
		say("  manages nothing in the team")
	}
	given := func(memberId *sidecar.Id) bool {
		return rights != nil && memberId != nil && slices.Contains(rights.MemberIds, *memberId)
	}
	for _, person := range role.People {
		who := person.Email
		if who == "" && person.MemberId != nil {
			who = names.member(*person.MemberId)
		}
		if given(person.MemberId) {
			// whoever may edit the rules can put another person's address on a member id, so a right names both
			who = names.asked(*person.MemberId, nil)
		}
		switch {
		case !person.Member:
			who += "  (not in the team)"
		case !person.InForce:
			who += "  (not in force yet)"
		case rights != nil && !given(person.MemberId):
			who += "  (has the access, not the rights)"
		}
		say("  person: %s", who)
	}
	if rights != nil {
		for _, memberId := range rights.MemberIds {
			if !slices.ContainsFunc(role.People, func(person *sidecar.TeamAccessPerson) bool {
				return person.MemberId != nil && *person.MemberId == memberId
			}) {
				say("  person: %s  (no longer in the role, and still has its rights)", names.asked(memberId, nil))
			}
		}
	}
	for _, sidecarId := range role.DeviceIds {
		line, device := names.device(sidecarId), names.devices[sidecarId]
		if device != nil && device.OutsideRange && device.RangeRole == role.Key {
			line += "  (" + urAclOutsideRangeText(access.AddressMoves) + ")"
		}
		if device != nil && device.LetIn != nil && device.LetIn.Way == sidecar.DeviceLetInKey {
			// a server or a computer that nobody was asked about
			line += "  (" + urDeviceLetIn(device.LetIn) + ")"
		}
		say("  %s", line)
	}
	for _, index := range role.Reach {
		if 0 <= index && index < len(access.Rules) {
			rule := access.Rules[index]
			say("  rule %s: %s may %s on %s", rule.RuleId, strings.Join(rule.Src, ", "), strings.Join(rule.Allow, ", "), strings.Join(rule.Dst, ", "))
		}
	}
}
