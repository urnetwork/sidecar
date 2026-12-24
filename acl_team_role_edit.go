//go:build !sidecar_http && !ios_extension

// A Team's own role in the policy document (§8.5's Roles; owner decisions 909, 911), edited in place as the app's Roles
// screen and `ur admin roles` do: its people are group:<group>'s, its devices carry tag:<tag>, whose tagOwners row lets
// the Owners and Admins apply it, and its access is one grant for each thing it reaches, whose src is exactly the two.
// A role adds no selector, evaluation step, row or server state: what these edits write is what a person could have
// written, and every reader compiles it as such.
//
//	read     AclTeamRoleOf answers the role's people and what it reaches, as the document says them
//	set      SetAclTeamRole gives the role these people and this access: the entries it lacks are added, the ones that
//	         stand are kept as written, and a grant of the role's own that is no longer asked goes
//	remove   RemoveAclTeamRole takes the group, the tag's row and every grant of the role's own; the person takes the role
//	         out of any other rule that names it first, since what that rule should then say is theirs to decide
//
// A grant of the role's own that says more than whom, which ports and which actions, an end or a way through, is a
// person's: set leaves it, and remove takes it with the role.
//
// Every edit is read back through ParseAclPolicy and leaves every other byte as written (acl_hujson_edit.go). On every
// leg but the ios_extension legs. Package-level functions, safe for concurrent use; the caller's source is not changed.

package sidecar

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

var (
	// The document cannot take the edit: it does not parse, or what was asked is no person, resource, port or action.
	ErrAclTeamRoleInvalid = errors.New("the team's rules cannot take that role")
	// Another rule of the document names the role.
	ErrAclTeamRoleNamed = errors.New("another of the team's rules names the role")
)

// One thing a role reaches, as a grant of the document says it: subjects or resources, the ports, none for any, and the
// actions, dial alone where none is named.
type AclTeamRoleReach struct {
	To    []string `json:"to"`
	Ports []string `json:"ports,omitempty"`
	Allow []string `json:"allow,omitempty"`
}

// The reach with its actions said.
func (self *AclTeamRoleReach) normal() *AclTeamRoleReach {
	normal := &AclTeamRoleReach{To: slices.Clone(self.To), Ports: slices.Clone(self.Ports), Allow: slices.Clone(self.Allow)}
	if len(normal.Allow) == 0 {
		normal.Allow = []string{"dial"}
	}
	return normal
}

// Whether two reaches say the same.
func (self *AclTeamRoleReach) equal(other *AclTeamRoleReach) bool {
	a, b := self.normal(), other.normal()
	return slices.Equal(a.To, b.To) && slices.Equal(a.Ports, b.Ports) && slices.Equal(a.Allow, b.Allow)
}

// The grant that gives source what the reach says, on one line.
func (self *AclTeamRoleReach) grantText(source []AclSelector) []byte {
	list := func(texts []string) []byte {
		elements := [][]byte{}
		for _, text := range texts {
			elements = append(elements, aclHujsonEditString(text))
		}
		return aclTeamRoleJoin('[', elements, ']')
	}
	from := []string{}
	for _, selector := range source {
		from = append(from, selector.String())
	}
	normal := self.normal()
	members := [][]byte{aclHujsonEditMemberText("src", list(from)), aclHujsonEditMemberText("dst", list(normal.To))}
	if 0 < len(normal.Ports) {
		members = append(members, aclHujsonEditMemberText("ip", list(normal.Ports)))
	}
	members = append(members, aclHujsonEditMemberText("allow", list(normal.Allow)))
	return aclTeamRoleJoin('{', members, '}')
}

// items between open and close, separated by commas.
func aclTeamRoleJoin(open byte, items [][]byte, close byte) []byte {
	joined := []byte{open}
	for i, item := range items {
		if 0 < i {
			joined = append(joined, ", "...)
		}
		joined = append(joined, item...)
	}
	return append(joined, close)
}

// A role as the document says it.
type AclTeamRole struct {
	// The emails of its people, as written.
	People []string
	Reach  []*AclTeamRoleReach
	// Whether it has grants of its own that say more than Reach can: an end, a way through, a note.
	Further bool
}

// One grant of the document whose src is exactly the role: its index in grants, and what it reaches, nil for one that
// says more.
type aclTeamRoleGrant struct {
	index int
	reach *AclTeamRoleReach
}

// A document's parts a role stands in, read once for an edit.
type aclTeamRoleDocument struct {
	scanner *aclHujsonEditScanner
	top     *aclHujsonEditObject
	// nil where the document has no such key
	groups    *aclHujsonEditObject
	tagOwners *aclHujsonEditObject
	grants    *aclHujsonEditArray
	own       []*aclTeamRoleGrant
}

// Reads source for role's edit.
func aclTeamRoleLocate(source []byte, role *TeamRole) (*aclTeamRoleDocument, error) {
	scanner, top, err := newAclHujsonEditScanner(source, ErrAclTeamRoleInvalid)
	if err != nil {
		return nil, err
	}
	document := &aclTeamRoleDocument{scanner: scanner, top: top}
	object := func(key string) (*aclHujsonEditObject, error) {
		member := top.member(key)
		if member == nil {
			return nil, nil
		}
		return scanner.object(member.valueStart)
	}
	if document.groups, err = object("groups"); err != nil {
		return nil, err
	}
	if document.tagOwners, err = object("tagOwners"); err != nil {
		return nil, err
	}
	member := top.member("grants")
	if member == nil {
		return document, nil
	}
	if document.grants, err = scanner.array(member.valueStart); err != nil {
		return nil, err
	}
	names := []string{}
	for _, selector := range role.selectors() {
		names = append(names, selector.String())
	}
	slices.Sort(names)
	for i, element := range document.grants.elements {
		fields := map[string]json.RawMessage{}
		if json.Unmarshal(scanner.text[element.start:element.end], &fields) != nil {
			return nil, ErrAclTeamRoleInvalid
		}
		from := []string{}
		if json.Unmarshal(fields["src"], &from) != nil {
			continue
		}
		slices.Sort(from)
		if !slices.Equal(from, names) {
			continue
		}
		grant := &aclTeamRoleGrant{index: i, reach: &AclTeamRoleReach{}}
		for key, value := range fields {
			var into *[]string
			switch key {
			case "src":
				continue
			case "dst":
				into = &grant.reach.To
			case "ip":
				into = &grant.reach.Ports
			case "allow":
				into = &grant.reach.Allow
			}
			if into == nil || json.Unmarshal(value, into) != nil {
				grant.reach = nil
				break
			}
		}
		document.own = append(document.own, grant)
	}
	return document, nil
}

// The strings of the array member holds.
func (self *aclTeamRoleDocument) strings(member *aclHujsonEditMember) (*aclHujsonEditArray, []string, error) {
	array, err := self.scanner.array(member.valueStart)
	if err != nil {
		return nil, nil, err
	}
	texts := []string{}
	if err := json.Unmarshal(self.scanner.text[member.valueStart:member.valueEnd], &texts); err != nil {
		return nil, nil, ErrAclTeamRoleInvalid
	}
	return array, texts, nil
}

// source with the member key: value added to object, the document's own key, or the key added holding it alone.
func (self *aclTeamRoleDocument) add(source []byte, key string, object *aclHujsonEditObject, member []byte) []byte {
	if object == nil {
		return aclHujsonEditAdd(source, self.top, aclHujsonEditMemberText(key, aclTeamRoleJoin('{', [][]byte{member}, '}')))
	}
	return aclHujsonEditAdd(source, object, member)
}

// edited as the readers take it, or a refusal.
func aclTeamRoleParsed(edited []byte) ([]byte, error) {
	if _, err := ParseAclPolicy(edited); err != nil {
		return nil, errors.Join(ErrAclTeamRoleInvalid, err)
	}
	return edited, nil
}

// The role's people and what it reaches, as the document source says them; empty for a document that holds neither.
func AclTeamRoleOf(source []byte, role *TeamRole) (*AclTeamRole, error) {
	document, err := aclTeamRoleLocate(source, role)
	if err != nil {
		return nil, err
	}
	held := &AclTeamRole{People: []string{}, Reach: []*AclTeamRoleReach{}}
	if document.groups != nil {
		if member := document.groups.member(role.selectors()[0].String()); member != nil {
			if _, held.People, err = document.strings(member); err != nil {
				return nil, err
			}
		}
	}
	for _, grant := range document.own {
		if grant.reach == nil {
			held.Further = true
			continue
		}
		held.Reach = append(held.Reach, grant.reach)
	}
	return held, nil
}

// source with the role holding people, emails, and reaching what reach says: the file header's set row.
func SetAclTeamRole(source []byte, role *TeamRole, people []string, reach []*AclTeamRoleReach) ([]byte, error) {
	wanted := []string{}
	for _, email := range people {
		selector, err := parseAclUser(email)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrAclTeamRoleInvalid, err)
		}
		if !slices.Contains(wanted, selector.Name) {
			wanted = append(wanted, selector.Name)
		}
	}
	for _, one := range reach {
		if len(one.To) == 0 {
			return nil, fmt.Errorf("%w: a role reaches something", ErrAclTeamRoleInvalid)
		}
	}
	selectors := role.selectors()
	edited, err := setAclTeamRolePeople(source, role, selectors[0].String(), wanted)
	if err != nil {
		return nil, err
	}
	document, err := aclTeamRoleLocate(edited, role)
	if err != nil {
		return nil, err
	}
	if tag := selectors[1].String(); document.tagOwners == nil || document.tagOwners.member(tag) == nil {
		edited = document.add(edited, "tagOwners", document.tagOwners, aclHujsonEditMemberText(tag, []byte(`["autogroup:admin"]`)))
		if document, err = aclTeamRoleLocate(edited, role); err != nil {
			return nil, err
		}
	}
	// what stands and is still asked stays as written; the rest of the role's own goes, the last first, so the indexes
	// before it hold
	missing := slices.Clone(reach)
	drops := []int{}
	for _, grant := range document.own {
		if grant.reach == nil {
			continue
		}
		index := slices.IndexFunc(missing, grant.reach.equal)
		if index < 0 {
			drops = append(drops, grant.index)
			continue
		}
		missing = slices.Delete(missing, index, index+1)
	}
	if edited, err = removeAclTeamRoleGrants(edited, role, drops); err != nil {
		return nil, err
	}
	for _, one := range missing {
		if document, err = aclTeamRoleLocate(edited, role); err != nil {
			return nil, err
		}
		grant := one.grantText(selectors)
		if document.grants == nil {
			edited = aclHujsonEditAdd(edited, document.top, aclHujsonEditMemberText("grants", aclTeamRoleJoin('[', [][]byte{grant}, ']')))
		} else {
			edited = aclHujsonEditAppend(edited, document.grants, grant)
		}
	}
	return aclTeamRoleParsed(edited)
}

// source with group holding exactly people, the entries that stay as written.
func setAclTeamRolePeople(source []byte, role *TeamRole, group string, people []string) ([]byte, error) {
	document, err := aclTeamRoleLocate(source, role)
	if err != nil {
		return nil, err
	}
	if document.groups == nil || document.groups.member(group) == nil {
		elements := [][]byte{}
		for _, email := range people {
			elements = append(elements, aclHujsonEditString(email))
		}
		return document.add(source, "groups", document.groups, aclHujsonEditMemberText(group, aclTeamRoleJoin('[', elements, ']'))), nil
	}
	edited := source
	missing := slices.Clone(people)
	_, held, err := document.strings(document.groups.member(group))
	if err != nil {
		return nil, err
	}
	for i := len(held) - 1; 0 <= i; i -= 1 {
		// a document may spell a person user:<email>
		selector, err := parseAclSelector(held[i], aclPositionGroupMember)
		if err != nil {
			return nil, errors.Join(ErrAclTeamRoleInvalid, err)
		}
		if index := slices.Index(missing, selector.Name); 0 <= index {
			missing = slices.Delete(missing, index, index+1)
			continue
		}
		if document, err = aclTeamRoleLocate(edited, role); err != nil {
			return nil, err
		}
		array, _, err := document.strings(document.groups.member(group))
		if err != nil {
			return nil, err
		}
		edited = aclHujsonEditRemoveElement(edited, array, i)
	}
	for _, email := range missing {
		if document, err = aclTeamRoleLocate(edited, role); err != nil {
			return nil, err
		}
		array, _, err := document.strings(document.groups.member(group))
		if err != nil {
			return nil, err
		}
		edited = aclHujsonEditAppend(edited, array, aclHujsonEditString(email))
	}
	return edited, nil
}

// source without the grants at indexes, in rising order.
func removeAclTeamRoleGrants(source []byte, role *TeamRole, indexes []int) ([]byte, error) {
	edited := source
	for _, index := range slices.Backward(indexes) {
		document, err := aclTeamRoleLocate(edited, role)
		if err != nil {
			return nil, err
		}
		edited = aclHujsonEditRemoveElement(edited, document.grants, index)
	}
	return edited, nil
}

// source without the role: the file header's remove row. ErrAclTeamRoleNamed while a rule that is not the role's own
// names its group or its tag.
func RemoveAclTeamRole(source []byte, role *TeamRole) ([]byte, error) {
	document, err := aclTeamRoleLocate(source, role)
	if err != nil {
		return nil, err
	}
	indexes := []int{}
	for _, grant := range document.own {
		indexes = append(indexes, grant.index)
	}
	edited, err := removeAclTeamRoleGrants(source, role, indexes)
	if err != nil {
		return nil, err
	}
	selectors := role.selectors()
	for _, part := range []struct {
		object func(document *aclTeamRoleDocument) *aclHujsonEditObject
		key    string
	}{
		{object: func(document *aclTeamRoleDocument) *aclHujsonEditObject { return document.groups }, key: selectors[0].String()},
		{object: func(document *aclTeamRoleDocument) *aclHujsonEditObject { return document.tagOwners }, key: selectors[1].String()},
	} {
		if document, err = aclTeamRoleLocate(edited, role); err != nil {
			return nil, err
		}
		object := part.object(document)
		if object == nil {
			continue
		}
		index := slices.IndexFunc(object.members, func(member aclHujsonEditMember) bool { return member.key == part.key })
		if 0 <= index {
			edited = aclHujsonEditRemoveMember(edited, object, index)
		}
	}
	if edited, err = aclTeamRoleParsed(edited); err != nil {
		return nil, err
	}
	names, err := aclTeamRoleNames(edited)
	if err != nil {
		return nil, err
	}
	if names.groups[role.Group] || names.tags[role.Tag] {
		return nil, fmt.Errorf("%w: take group:%s and tag:%s out of it first", ErrAclTeamRoleNamed, role.Group, role.Tag)
	}
	return edited, nil
}

// Every tag and group the document names, anywhere.
func aclTeamRoleNames(source []byte) (*aclSaveNames, error) {
	policy, err := ParseAclPolicy(source)
	if err != nil {
		return nil, errors.Join(ErrAclTeamRoleInvalid, err)
	}
	return aclSaveNamesOf(policy), nil
}
