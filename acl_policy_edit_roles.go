//go:build !ios_extension && !sidecar_http

// Editing the roles that a Team makes of its own in the policy's source (DESIGN-UI TM5, TM6; DESIGN §7.5; owner decisions
// 1286, 1290), beside the edits of its rules (acl_policy_edit.go) and by the same rules: only what an edit changes is
// written, and every other byte stays.
//
//	made of   a role has a group for its people and a tag for its devices. One that the document doesn't have yet is made
//	          with the role: the group with nobody in it, the tag for the Team's admins to give. A person_add after the
//	          role_add finds that group
//	id        the caller draws it, so that the plan the person reads and its save are about the same document
//	range     "16.0/22" as written, "" for none, "/22" for one of that size: the one that the role has, else one around it,
//	          else a free one where the fewest devices stand (aclRoleRangeFree)
//	rights    are not the policy's. A role that still gives some isn't removed (aclPolicyEditRoleRights, by the plan)
//	taking    a role out leaves its group and tag, whose rules go on as they were

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
)

// What an edit of a role does (AclPolicyEdit.Act).
const (
	AclPolicyEditRoleAdd    = "role_add"
	AclPolicyEditRoleSet    = "role_set"
	AclPolicyEditRoleRemove = "role_remove"
	// a built-in role's range of addresses
	AclPolicyEditRoleRange = "role_range"
	// the provider's group that a role follows, an own role's or a built-in one's, and nothing else of the role
	AclPolicyEditRoleDirectory = "role_directory"
)

// Why an edit of a role can't be made (AclPolicyEditRefusal.Reason).
const (
	// the role still lets its people manage something, which is taken first
	AclPolicyRefusedRoleRights = "role_has_rights"
	// no role can have the name, or another has it. Text is the core's words
	AclPolicyRefusedName = "name"
)

// The keys of a role's entry in the order a new one is written, each with its value.
func aclPolicyRoleKeys(role *AclOwnRole) []struct{ key, value string } {
	id := ""
	if role.BuiltIn == "" {
		id = role.Id.String()
	}
	return []struct{ key, value string }{
		{key: "id", value: id}, {key: "name", value: role.Name}, {key: "builtIn", value: role.BuiltIn}, {key: "group", value: role.Group},
		{key: "tag", value: role.Tag}, {key: "range", value: role.Range}, {key: "directory", value: role.Directory},
	}
}

// A new entry's text: one line, each key that it has.
func aclPolicyRoleText(role *AclOwnRole) []byte {
	members := [][]byte{}
	for _, each := range aclPolicyRoleKeys(role) {
		if each.value != "" {
			members = append(members, aclHujsonEditMemberText(each.key, aclHujsonEditString(each.value)))
		}
	}
	return slices.Concat([]byte("{ "), bytes.Join(members, []byte(", ")), []byte(" }"))
}

// The role at text, which the readers took.
func aclPolicyRoleOfText(text []byte) (*AclOwnRole, error) {
	read := struct {
		Id        string `json:"id"`
		Name      string `json:"name"`
		Group     string `json:"group"`
		Tag       string `json:"tag"`
		Range     string `json:"range"`
		Directory string `json:"directory"`
		BuiltIn   string `json:"builtIn"`
	}{}
	standard, err := aclStandardizeHujson(text)
	if err != nil {
		return nil, errors.Join(errAclPolicyEditDocument, err)
	}
	if err := json.Unmarshal(standard, &read); err != nil {
		return nil, errAclPolicyEditDocument
	}
	role := &AclOwnRole{Name: read.Name, Group: read.Group, Tag: read.Tag, Range: read.Range, Directory: read.Directory, BuiltIn: read.BuiltIn}
	if read.Id != "" {
		if role.Id, err = ParseId(read.Id); err != nil {
			return nil, errAclPolicyEditDocument
		}
	}
	return role, nil
}

// The entry at text with the keys that differ from role's changed, and every other byte as it was.
func aclPolicyRoleSet(text []byte, role *AclOwnRole) ([]byte, error) {
	now, err := aclPolicyRoleOfText(text)
	if err != nil {
		return nil, err
	}
	has := aclPolicyRoleKeys(now)
	for i, want := range aclPolicyRoleKeys(role) {
		if want.key == "id" || want.value == has[i].value {
			// an id has two texts, and the entry keeps its own
			continue
		}
		// each change moves what follows it
		_, object, err := newAclHujsonEditScanner(text, errAclPolicyEditDocument)
		if err != nil {
			return nil, err
		}
		index := slices.IndexFunc(object.members, func(member aclHujsonEditMember) bool { return member.key == want.key })
		switch {
		case want.value != "" && 0 <= index:
			text = slices.Concat(text[:object.members[index].valueStart], aclHujsonEditString(want.value), text[object.members[index].valueEnd:])
		case want.value != "":
			members := object.editList(text)
			members.add(len(members.items), aclHujsonEditMemberText(want.key, aclHujsonEditString(want.value)), false, nil)
			text = slices.Concat(text[:object.open+1], members.bytes(), text[object.close:])
		case 0 <= index:
			members := object.editList(text)
			members.take(index)
			text = slices.Concat(text[:object.open+1], members.bytes(), text[object.close:])
		}
	}
	return text, nil
}

// The roles as the edits so far leave them, each at its item's place.
func (self *aclPolicyEditor) roles() (*aclPolicyEditList, []*AclOwnRole, error) {
	list, err := self.list("roles", false)
	if err != nil {
		return nil, nil, err
	}
	roles := []*AclOwnRole{}
	for _, item := range list.items {
		role, err := aclPolicyRoleOfText(item.text)
		if err != nil {
			return nil, nil, err
		}
		roles = append(roles, role)
	}
	return list, roles, nil
}

// Adds, changes or takes out one role, or what the document says of a built-in one.
func (self *aclPolicyEditor) applyRole(i int, edit *AclPolicyEdit) error {
	list, roles, err := self.roles()
	if err != nil {
		return err
	}
	place := slices.IndexFunc(roles, func(role *AclOwnRole) bool {
		if edit.Act == AclPolicyEditRoleRange || edit.BuiltIn != "" {
			return edit.BuiltIn != "" && role.BuiltIn == edit.BuiltIn
		}
		return role.BuiltIn == "" && edit.RoleId != nil && role.Id == *edit.RoleId
	})
	wanted := &AclOwnRole{}
	switch edit.Act {
	case AclPolicyEditRoleRemove:
		if place < 0 {
			// it is gone already
			return nil
		}
		self.takeRole(i, edit, list, place, roles[place])
		return nil
	case AclPolicyEditRoleRange, AclPolicyEditRoleDirectory:
		if edit.Act == AclPolicyEditRoleDirectory && edit.BuiltIn == "" {
			if place < 0 {
				// somebody took it out meanwhile
				self.conflict(i)
				return nil
			}
			*wanted = *roles[place]
			wanted.Directory = edit.Directory
			break
		}
		if _, found := aclRoleBuiltIns[edit.BuiltIn]; !found {
			self.refuse(i, "built_in", edit.BuiltIn, AclPolicyRefusedText, aclPolicyRefusal("not a built-in role"))
			return nil
		}
		wanted.BuiltIn = edit.BuiltIn
		if 0 <= place {
			wanted.Range, wanted.Directory = roles[place].Range, roles[place].Directory
		}
		if edit.Act == AclPolicyEditRoleRange {
			wanted.Range = edit.Range
		} else {
			wanted.Directory = edit.Directory
		}
		if wanted.Range == "" && wanted.Directory == "" {
			if 0 <= place {
				self.takeRole(i, edit, list, place, roles[place])
			}
			return nil
		}
	default:
		if edit.Role == nil || edit.Act == AclPolicyEditRoleAdd && edit.Role.Id == (Id{}) {
			self.refuse(i, "", "", AclPolicyRefusedEmpty, aclPolicyRefusal("a role with no id or no name"))
			return nil
		}
		*wanted = *edit.Role
		wanted.BuiltIn = ""
		if edit.Act == AclPolicyEditRoleAdd {
			place = slices.IndexFunc(roles, func(role *AclOwnRole) bool { return role.BuiltIn == "" && role.Id == wanted.Id })
		} else if edit.RoleId != nil {
			wanted.Id = *edit.RoleId
		}
		if (0 <= place) == (edit.Act == AclPolicyEditRoleAdd) {
			// somebody took it out meanwhile, or made one with this id
			self.conflict(i)
			return nil
		}
	}
	if !self.roleRange(i, wanted, roles, place) || !self.roleFits(i, wanted, roles, place) {
		return nil
	}
	if err := self.makeRoleParts(wanted); err != nil {
		return err
	}
	if place < 0 {
		item := list.add(len(list.items), aclPolicyRoleText(wanted), true, self.indentation)
		list.changed, list.writers[item] = true, i
		self.change(AclPolicyEditChange{Act: edit.Act, Edit: i, Role: wanted.shown(), After: item.shown(), FollowsGroup: DirectoryGroupShown(wanted.Directory)})
		return nil
	}
	item := list.items[place]
	text, err := aclPolicyRoleSet(item.text, wanted)
	if err != nil {
		return err
	}
	if bytes.Equal(text, item.text) {
		return nil
	}
	before := item.shown()
	item.text = text
	list.changed, list.writers[item] = true, i
	self.change(AclPolicyEditChange{Act: edit.Act, Edit: i, Role: wanted.shown(), Before: before, After: item.shown(), FollowsGroup: DirectoryGroupShown(wanted.Directory)})
	return nil
}

// Takes the entry at place out.
func (self *aclPolicyEditor) takeRole(i int, edit *AclPolicyEdit, list *aclPolicyEditList, place int, role *AclOwnRole) {
	taken := list.take(place)
	list.changed = true
	self.change(AclPolicyEditChange{Act: edit.Act, Edit: i, Role: role.shown(), Before: taken.shown(), FollowsGroup: DirectoryGroupShown(role.Directory)})
}

// Gives wanted a range where it asks for a size alone: the one it has where that is of the size, else aclRoleRangeFree's.
// False where there is none, which is noted.
func (self *aclPolicyEditor) roleRange(i int, wanted *AclOwnRole, roles []*AclOwnRole, place int) bool {
	size, asks := strings.CutPrefix(wanted.Range, "/")
	if !asks {
		return true
	}
	if 0 <= place && strings.HasSuffix(roles[place].Range, wanted.Range) {
		wanted.Range = roles[place].Range
		return true
	}
	bits, err := strconv.Atoi(size)
	if err != nil {
		self.refuse(i, "range", wanted.Range, AclPolicyRefusedText, err)
		return false
	}
	others := slices.Clone(roles)
	if 0 <= place {
		others = slices.Delete(others, place, place+1)
	}
	own := ""
	if 0 <= place {
		own = roles[place].Range
	}
	free, err := aclRoleRangeFree(others, bits, own, self.held)
	if err != nil {
		self.refuse(i, "range", wanted.Range, AclPolicyRefusedLimit, err)
		return false
	}
	wanted.Range = free
	return true
}

// Whether the readers take wanted by itself and beside the other roles, with what they say of it noted where they don't.
func (self *aclPolicyEditor) roleFits(i int, wanted *AclOwnRole, roles []*AclOwnRole, place int) bool {
	if wanted.BuiltIn == "" && slices.ContainsFunc(roles, func(role *AclOwnRole) bool {
		return role.BuiltIn == "" && role.Id != wanted.Id && role.Name == wanted.Name
	}) {
		self.refuse(i, "name", wanted.Name, AclPolicyRefusedName, aclPolicyRefusal("another role has this name"))
		return false
	}
	others := [][]byte{}
	for k, role := range roles {
		if k != place {
			others = append(others, aclPolicyRoleText(role))
		}
	}
	reads := func(role *AclOwnRole, beside [][]byte) error {
		groups, tags := map[string][]string{}, map[string][]string{}
		for _, each := range append(slices.Clone(roles), role) {
			if each.Group != "" {
				groups[each.Group] = []string{}
			}
			if each.Tag != "" {
				tags[each.Tag] = []string{"autogroup:admin"}
			}
		}
		groupsText, err := json.Marshal(groups)
		if err != nil {
			return err
		}
		tagsText, err := json.Marshal(tags)
		if err != nil {
			return err
		}
		entries := bytes.Join(append(slices.Clone(beside), aclPolicyRoleText(role)), []byte(", "))
		_, err = ParseAclPolicy(slices.Concat([]byte(`{"groups": `), groupsText, []byte(`, "tagOwners": `), tagsText, []byte(`, "roles": [`), entries, []byte("]}")))
		return err
	}
	err := reads(wanted, others)
	if err == nil {
		return true
	}
	if wanted.BuiltIn == "" {
		named := *wanted
		if named.Name = "a"; reads(&named, nil) == nil && reads(wanted, nil) != nil {
			self.refuse(i, "name", wanted.Name, AclPolicyRefusedName, err)
			return false
		}
	}
	unranged := *wanted
	if unranged.Range = ""; wanted.Range != "" && (wanted.BuiltIn != "" || reads(&unranged, others) == nil) {
		self.refuse(i, "range", wanted.Range, AclPolicyRefusedText, err)
		return false
	}
	self.refuse(i, "", "", AclPolicyRefusedRule, err)
	return false
}

// Makes the group and the tag that role is made of where the document has none.
func (self *aclPolicyEditor) makeRoleParts(role *AclOwnRole) error {
	for _, part := range []struct {
		key   string
		name  string
		value string
	}{{key: "groups", name: role.Group, value: "[]"}, {key: "tagOwners", name: role.Tag, value: `["autogroup:admin"]`}} {
		if part.name == "" {
			continue
		}
		list, err := self.list(part.key, true)
		if err != nil {
			return err
		}
		item, _, _, err := self.groupEntry(list, part.name)
		if err != nil {
			return err
		}
		if item == nil {
			list.add(len(list.items), aclHujsonEditMemberText(part.name, []byte(part.value)), true, self.indentation)
			list.changed = true
		}
	}
	return nil
}

// Refuses each edit that takes out a role whose people the log at state lets manage something.
func aclPolicyEditRoleRights(state *ConfigState, edits []*AclPolicyEdit) []*AclPolicyEditRefusal {
	refusals := []*AclPolicyEditRefusal{}
	for i, edit := range edits {
		if edit == nil || edit.Act != AclPolicyEditRoleRemove || edit.RoleId == nil {
			continue
		}
		for _, row := range state.RoleRights() {
			if row.GetRights() != 0 && bytes.Equal(row.GetRoleId(), edit.RoleId.Bytes()) {
				refusals = append(refusals, &AclPolicyEditRefusal{Edit: i, Reason: AclPolicyRefusedRoleRights})
			}
		}
	}
	return refusals
}

// Whom the plan adds to the group of a role that the log lets follow a group at the sign-in provider: the devices take the
// role again from whoever left that group (directory_roles_leave.go). One warning for each such role.
func aclPolicyFollowWarnings(state *ConfigState, policy *AclPolicy, plan *AclPolicyEditPlan) []*AclPolicyWarning {
	warnings := []*AclPolicyWarning{}
	for _, role := range policy.Roles {
		if role.BuiltIn != "" || role.Group == "" || !state.RoleFollowsGroup(ConfigFollowRole{RoleId: role.Id}, role.Directory) {
			continue
		}
		memberIds := []Id{}
		for _, change := range plan.Changes {
			if change.Act != AclPolicyEditPersonAdd || change.Group != role.Group {
				continue
			}
			for _, person := range plan.People {
				if strings.EqualFold(person.Email, change.Email) && !slices.Contains(memberIds, person.MemberId) {
					memberIds = append(memberIds, person.MemberId)
				}
			}
		}
		if len(memberIds) != 0 {
			warnings = append(warnings, &AclPolicyWarning{Id: AclPolicyWarnFollows, Members: memberIds, Texts: []string{DirectoryGroupShown(role.Directory)}})
		}
	}
	return warnings
}
