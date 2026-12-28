//go:build !ios_extension && !sidecar_http

// Editing the policy's rules, its groups' people and its tests in the document's own source (DESIGN-UI TM6, TM7; §8.5,
// §8.8; owner decision 1286), for a page that shows a rule by who, what and which way, and never the file:
//
//	names     an edit names a rule or a test by its exact text as the person saw it, with its place for one that is
//	          written twice. A rule that somebody changed or took out meanwhile is in no list with that text, so the
//	          edit is a conflict and changes nothing. Every other save, by a person at a page or `ur acl push`, leaves the
//	          edit as good as it was
//	keeps     an edit writes the keys whose values it changes, and in a list the entries that come or go. Everything else
//	          stays as its writer wrote it, byte for byte: comments, order, spacing, and the keys and blocks that no page
//	          draws, which TeamAccess names for the page to say so
//	order     has no meaning for access, since grants add up (§8.2). Moving a rule moves it with the comment above it
//	people    a group's list is edited by address. A group that a directory keeps (group:<name>@<domain>) is the
//	          directory's
//	roles     the Team's own are edited in acl_policy_edit_roles.go
//	left      somebody who left the network is still named by the document, which no save takes then (§8.8). AclPolicyEditPersonDrop
//	          takes that address out of everything these edits reach
//
// Each result is read back through ParseAclPolicy. Whether it may be saved is the save's own plan to say
// (acl_policy_edit_plan.go). Package-level functions, safe for concurrent use; the caller's source is not changed.

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// What an edit does (AclPolicyEdit.Act).
const (
	AclPolicyEditRuleAdd    = "rule_add"
	AclPolicyEditRuleSet    = "rule_set"
	AclPolicyEditRuleRemove = "rule_remove"
	AclPolicyEditRuleMove   = "rule_move"
	// a group's entry, with nobody in it, and a whole entry
	AclPolicyEditGroupAdd    = "group_add"
	AclPolicyEditGroupRemove = "group_remove"
	// one address of a group's entry
	AclPolicyEditPersonAdd    = "person_add"
	AclPolicyEditPersonRemove = "person_remove"
	// one address out of every group, rule, tag's owners and test
	AclPolicyEditPersonDrop = "person_drop"
	// one line of a test's accept or deny, or the whole test
	AclPolicyEditCheckRemove = "check_remove"
)

// Why an edit can't be made (AclPolicyEditRefusal.Reason): what the edit itself says, then what the document with it says
// (aclPolicyRefusalReasons).
const (
	// nothing that a policy can name or hold
	AclPolicyRefusedText = "text"
	// something that this field does not take
	AclPolicyRefusedPlace = "place"
	// a field that every rule has
	AclPolicyRefusedEmpty = "empty"
	// the group is a directory's
	AclPolicyRefusedDirectory = "directory_group"
	// a role of the Team's own is made of the group (DESIGN.md §7.5)
	AclPolicyRefusedRole = "role_names_group"
	// the rule's parts do not go together
	AclPolicyRefusedRule = "rule"

	AclPolicyRefusedPerson    = "not_in_team"
	AclPolicyRefusedGroup     = "no_group"
	AclPolicyRefusedTag       = "no_tag"
	AclPolicyRefusedNetwork   = "no_network"
	AclPolicyRefusedRepo      = "no_repo"
	AclPolicyRefusedPorts     = "ports"
	AclPolicyRefusedVia       = "via"
	AclPolicyRefusedApprovers = "approvers"
	AclPolicyRefusedTooLong   = "too_long"
	AclPolicyRefusedLimit     = "limit"
	// something the network has not turned on
	AclPolicyRefusedFeature = "feature_off"
	AclPolicyRefusedOther   = "other"
)

var errAclPolicyEditDocument = errors.New("acl edit: the policy doesn't take this change in place")

// A rule or a test as the person saw it.
type AclPolicyEditAt struct {
	// its place in its list, from 0
	Index int `json:"index"`
	// its exact text in the document
	Text string `json:"text,omitempty"`
	// in place of both: the how-manieth rule that these edits add to this list, from 1
	Added int `json:"added,omitempty"`
}

// The fields of a rule that a page draws, as §8.4 and §8.5 write their values.
type AclPolicyRuleFields struct {
	Id    string   `json:"id,omitempty"`
	Note  string   `json:"note,omitempty"`
	Src   []string `json:"src"`
	Dst   []string `json:"dst"`
	Allow []string `json:"allow"`
	// none for every port
	Ports []string `json:"ports,omitempty"`
	Via   []string `json:"via,omitempty"`
	// ms since the epoch, 0 for none
	ExpiresMs int64 `json:"expires_ms,omitempty"`
	// a request rule's
	Approver    []string `json:"approver,omitempty"`
	Approvers   int      `json:"approvers,omitempty"`
	MaxExpiryMs int64    `json:"max_expiry_ms,omitempty"`
}

// One edit. They take effect in their order, each naming the document as it was before the first.
type AclPolicyEdit struct {
	Act string `json:"act"`
	// a rule's list: TeamAccessRuleGrant or TeamAccessRuleRequest
	Kind string `json:"kind,omitempty"`
	// the rule, or the test of a check
	At *AclPolicyEditAt `json:"at,omitempty"`
	// what an added or changed rule says
	Rule *AclPolicyRuleFields `json:"rule,omitempty"`
	// the rule that an added or moved one goes below. Nil for an added rule is the list's end; an Index of -1 its start
	After *AclPolicyEditAt `json:"after,omitempty"`
	// group:<name>
	Group string `json:"group,omitempty"`
	Email string `json:"email,omitempty"`
	// a check's: "accept" or "deny" and its text, or "src" for the whole test
	List  string `json:"list,omitempty"`
	Check string `json:"check,omitempty"`
	// a role of the Team's own, and what an added or changed one is, whole. An added one has its id in Role
	RoleId *Id         `json:"role_id,omitempty"`
	Role   *AclOwnRole `json:"role,omitempty"`
	// a built-in role, and the range it gets, "" for none (acl_policy_edit_roles.go)
	BuiltIn string `json:"built_in,omitempty"`
	Range   string `json:"range,omitempty"`
	// the provider's group that a role follows, group:<name>@<domain>, "" for none: of RoleId, or of BuiltIn
	Directory string `json:"directory,omitempty"`
}

// An edit that can't be made as it stands.
type AclPolicyEditRefusal struct {
	// its place among the edits, -1 for a part of the document that none of them wrote
	Edit int `json:"edit"`
	// the field of AclPolicyRuleFields, "email", "group", a role's "name", "range" or "built_in", or "" for the whole
	Field string `json:"field,omitempty"`
	// an AclPolicyRefused* value
	Reason string `json:"reason"`
	// what the field says that is refused, where one entry of it is
	Value string `json:"value,omitempty"`
	// the core's own words
	Text string `json:"text,omitempty"`
}

// What one edit changed, as the document writes it, with the comments that belong to it.
type AclPolicyEditChange struct {
	// the edit's Act, or AclPolicyEditRuleRemove for a rule that a dropped address left with nobody
	Act  string `json:"act"`
	Edit int    `json:"edit"`
	Kind string `json:"kind,omitempty"`
	// "" for what was not there before, or is not after
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
	Group  string `json:"group,omitempty"`
	Email  string `json:"email,omitempty"`
	// a role's name, a built-in one's as TeamAccess has it
	Role string `json:"role,omitempty"`
	// the identity provider's group that the role follows from then on, or that one taken out followed, as the provider
	// called it (DirectoryGroupShown); "" for none
	FollowsGroup string `json:"follows_group,omitempty"`
}

// The document with the edits in it.
type AclPolicyEdited struct {
	// Nil where an edit is a conflict or refused.
	Document []byte
	Changes  []*AclPolicyEditChange
	// the edits whose rule or test is no more as the person saw it
	Conflicts []int
	Refusals  []*AclPolicyEditRefusal
	// by list, the places in the edited document of the rules that the edits wrote, and which edit did
	written map[string]map[int]int
	// the edited document's tests as the first one had them
	tests []AclPolicyEditAt
}

// How a page's field stands in a rule's source.
type aclPolicyRuleField struct {
	name string
	key  string
	// a list's entries, each as the texts it means, more than one for allow's *
	parse func(text string) ([]string, error)
	list  func(fields *AclPolicyRuleFields) []string
	// a value that is no list, nil where the rule has none
	value func(fields *AclPolicyRuleFields) []byte
}

// How a field reads an entry that parse takes and text writes back.
func aclPolicyFieldTexts[T any](parse func(text string) (T, error), text func(T) string) func(text string) ([]string, error) {
	return func(entry string) ([]string, error) {
		value, err := parse(entry)
		if err != nil {
			return nil, err
		}
		return []string{text(value)}, nil
	}
}

// How a field reads an entry that names somebody or something at position.
func aclPolicyFieldSelectors(position aclPosition) func(text string) ([]string, error) {
	return aclPolicyFieldTexts(func(text string) (AclSelector, error) { return parseAclSelector(text, position) }, AclSelector.String)
}

// A text as the document writes it, nil for none.
func aclPolicyFieldString(text string) []byte {
	if text == "" {
		return nil
	}
	return aclHujsonEditString(text)
}

var aclPolicyRuleFieldShared = []aclPolicyRuleField{
	{name: "id", key: "id", value: func(fields *AclPolicyRuleFields) []byte { return aclPolicyFieldString(fields.Id) }},
	{name: "src", key: "src", parse: aclPolicyFieldSelectors(aclPositionSrc), list: func(fields *AclPolicyRuleFields) []string { return fields.Src }},
	{name: "dst", key: "dst", parse: aclPolicyFieldTexts(parseAclResource, AclResource.String), list: func(fields *AclPolicyRuleFields) []string { return fields.Dst }},
	{name: "allow", key: "allow", list: func(fields *AclPolicyRuleFields) []string { return fields.Allow }, parse: aclPolicyFieldActions},
}

// One text of a rule's allow as the actions it names, each of them for "*".
func aclPolicyFieldActions(text string) ([]string, error) {
	if text == "*" {
		names := []string{}
		for name := range aclNameActions {
			names = append(names, name)
		}
		slices.Sort(names)
		return names, nil
	}
	action, err := parseAclAction(text)
	if err != nil {
		return nil, err
	}
	return []string{aclActionName(action)}, nil
}

// A rule's fields by list, in the order a new rule writes them.
var aclPolicyRuleFieldsOf = map[string][]aclPolicyRuleField{
	TeamAccessRuleGrant: slices.Concat(aclPolicyRuleFieldShared, []aclPolicyRuleField{
		{name: "ports", key: "ip", parse: aclPolicyFieldTexts(parseAclPortRange, aclPortRangeCanonical), list: func(fields *AclPolicyRuleFields) []string { return fields.Ports }},
		{name: "via", key: "via", parse: aclPolicyFieldSelectors(aclPositionVia), list: func(fields *AclPolicyRuleFields) []string { return fields.Via }},
		{name: "expires", key: "expires", value: func(fields *AclPolicyRuleFields) []byte {
			if fields.ExpiresMs == 0 {
				return nil
			}
			return aclHujsonEditString(time.UnixMilli(fields.ExpiresMs).UTC().Format(time.RFC3339))
		}},
		{name: "note", key: "note", value: func(fields *AclPolicyRuleFields) []byte { return aclPolicyFieldString(fields.Note) }},
	}),
	TeamAccessRuleRequest: slices.Concat(aclPolicyRuleFieldShared, []aclPolicyRuleField{
		{name: "approver", key: "approver", parse: aclPolicyFieldSelectors(aclPositionApprover), list: func(fields *AclPolicyRuleFields) []string { return fields.Approver }},
		{name: "approvers", key: "approvers", value: func(fields *AclPolicyRuleFields) []byte {
			if fields.Approvers <= 1 {
				return nil
			}
			return []byte(strconv.Itoa(fields.Approvers))
		}},
		{name: "max_expiry", key: "maxExpiry", value: func(fields *AclPolicyRuleFields) []byte {
			return aclPolicyFieldString(aclDurationText(time.Duration(fields.MaxExpiryMs) * time.Millisecond))
		}},
		{name: "note", key: "note", value: func(fields *AclPolicyRuleFields) []byte { return aclPolicyFieldString(fields.Note) }},
	}),
}

// The document's key for each list of rules.
var aclPolicyRuleLists = []struct {
	kind string
	key  string
}{
	{kind: TeamAccessRuleGrant, key: "grants"},
	{kind: TeamAccessRuleRequest, key: "requests"},
}

// What maxExpiry writes for a duration, "" for the document's default and for none that §8.5 can write.
func aclDurationText(duration time.Duration) string {
	switch {
	case duration == AclMaxExpiryNone:
		return "none"
	case duration <= 0 || duration == DefaultAclPolicySettings().MaxExpiryDefault:
		return ""
	case duration%(24*time.Hour) == 0:
		return strconv.FormatInt(int64(duration/(24*time.Hour)), 10) + "d"
	case duration%time.Hour == 0:
		return strconv.FormatInt(int64(duration/time.Hour), 10) + "h"
	}
	return strconv.FormatInt(int64(duration/time.Minute), 10) + "m"
}

// A grant's fields as a page draws them.
func aclPolicyFieldsOfGrant(grant *AclGrant) *AclPolicyRuleFields {
	fields := &AclPolicyRuleFields{
		Id: grant.Id, Note: grant.Note, Src: teamAccessTexts(grant.Src, AclSelector.String), Dst: teamAccessTexts(grant.Dst, AclResource.String),
		Allow: teamAccessTexts(grant.Allow, aclActionName), Ports: teamAccessTexts(grant.Ip, aclPortRangeCanonical), Via: teamAccessTexts(grant.Via, AclSelector.String),
	}
	if !grant.Expires.IsZero() {
		fields.ExpiresMs = grant.Expires.UnixMilli()
	}
	return fields
}

// A request rule's, with §8.6's defaults where it writes none.
func aclPolicyFieldsOfRequest(request *AclRequest) *AclPolicyRuleFields {
	return &AclPolicyRuleFields{
		Id: request.Id, Note: request.Note, Src: teamAccessTexts(request.Src, AclSelector.String), Dst: teamAccessTexts(request.Dst, AclResource.String),
		Allow: teamAccessTexts(request.Allow, aclActionName), Approver: teamAccessTexts(request.Approver, AclSelector.String),
		Approvers: int(request.Approvers), MaxExpiryMs: request.MaxExpiry.Milliseconds(),
	}
}

// A rule as the document writes it: its exact text, the comment that goes with it, and the keys that no page draws.
type aclPolicyRuleSource struct {
	text    string
	comment string
	kept    []string
}

// The rules of source by list, in the order ParseAclPolicy answers them.
func aclPolicyRuleSources(source []byte) (map[string][]aclPolicyRuleSource, error) {
	scanner, top, err := newAclHujsonEditScanner(source, errAclPolicyEditDocument)
	if err != nil {
		return nil, err
	}
	sources := map[string][]aclPolicyRuleSource{}
	for _, list := range aclPolicyRuleLists {
		member := top.member(list.key)
		if member == nil {
			continue
		}
		items, open, _, err := scanner.editArray(source, member.valueStart)
		if err != nil {
			return nil, err
		}
		offset := open + 1 + len(items.head)
		for _, item := range items.items {
			offset += len(item.before) + len(item.note)
			rule, err := scanner.object(offset)
			if err != nil {
				return nil, err
			}
			made := aclPolicyRuleSource{text: string(item.text)}
			for _, key := range rule.members {
				if !slices.ContainsFunc(aclPolicyRuleFieldsOf[list.kind], func(field aclPolicyRuleField) bool { return field.key == key.key }) {
					made.kept = append(made.kept, key.key)
				}
			}
			bare := *item
			bare.text = nil
			made.comment = strings.TrimSpace(bare.shown())
			sources[list.kind] = append(sources[list.kind], made)
			offset += len(item.text) + len(item.middle) + len(item.after)
			if item.comma {
				offset += 1
			}
		}
	}
	return sources, nil
}

// The first item of a list with a text, which an edit finds a moved rule by.
type aclPolicyEditFirst struct {
	item *aclEditItem
	text string
}

// One list of the document while it is edited.
type aclPolicyEditList struct {
	*aclEditList
	key string
	// the items as they were before the first edit, each with its text of then
	first []aclPolicyEditFirst
	// what the edits did with an item: which edit wrote it last
	writers map[*aclEditItem]int
	open    int
	close   int
	// the document has no such key yet
	missing bool
	changed bool
}

// Where item stands in the list, -1 for nowhere.
func (self *aclPolicyEditList) place(item *aclEditItem) int {
	return slices.Index(self.items, item)
}

// The item that at names: the one at its place, else the first with its text, nil for none.
func (self *aclPolicyEditList) find(at *AclPolicyEditAt) *aclEditItem {
	if at == nil || at.Text == "" {
		return nil
	}
	if 0 <= at.Index && at.Index < len(self.first) && self.first[at.Index].text == at.Text {
		return self.first[at.Index].item
	}
	if i := slices.IndexFunc(self.first, func(first aclPolicyEditFirst) bool { return first.text == at.Text }); 0 <= i {
		return self.first[i].item
	}
	return nil
}

// The working state of one ApplyAclPolicyEdits.
type aclPolicyEditor struct {
	source  []byte
	scanner *aclHujsonEditScanner
	top     *aclHujsonEditObject
	lists   map[string]*aclPolicyEditList
	edited  *AclPolicyEdited
	// the rules that the edits added, by list, in their order
	added map[string][]*aclEditItem
	// the spaces that a top-level key's line begins with
	indentation []byte
	// how many addresses in a range are held, nil where nobody says
	held func(hosts aclRoleRange) int
}

// Notes why the edit at a place can't stand, for the page to say beside its field.
func (self *aclPolicyEditor) refuse(edit int, field string, value string, reason string, err error) {
	refusal := &AclPolicyEditRefusal{Edit: edit, Field: field, Value: value, Reason: reason}
	if err != nil {
		refusal.Text = err.Error()
	}
	self.edited.Refusals = append(self.edited.Refusals, refusal)
}

// Notes that somebody else changed what the edit at a place is about.
func (self *aclPolicyEditor) conflict(edit int) {
	self.edited.Conflicts = append(self.edited.Conflicts, edit)
}

// Notes what an edit did, before and after.
func (self *aclPolicyEditor) change(change AclPolicyEditChange) {
	self.edited.Changes = append(self.edited.Changes, &change)
}

// The document's list under key, an object's members for an object, taken apart once.
func (self *aclPolicyEditor) list(key string, object bool) (*aclPolicyEditList, error) {
	if list := self.lists[key]; list != nil {
		return list, nil
	}
	list := &aclPolicyEditList{aclEditList: &aclEditList{}, key: key, missing: true, writers: map[*aclEditItem]int{}}
	if member := self.top.member(key); member != nil {
		list.missing = false
		if object {
			value, err := self.scanner.object(member.valueStart)
			if err != nil {
				return nil, err
			}
			list.aclEditList, list.open, list.close = value.editList(self.source), value.open, value.close
		} else {
			var err error
			if list.aclEditList, list.open, list.close, err = self.scanner.editArray(self.source, member.valueStart); err != nil {
				return nil, err
			}
		}
	}
	for _, item := range list.items {
		list.first = append(list.first, aclPolicyEditFirst{item: item, text: string(item.text)})
	}
	self.lists[key] = list
	return list, nil
}

// source with edits in it. An error is a source that the readers would refuse, or one that an edit made so; an edit
// that is a conflict or can't be made is in the answer.
func ApplyAclPolicyEdits(source []byte, edits []*AclPolicyEdit) (*AclPolicyEdited, error) {
	return applyAclPolicyEdits(source, edits, nil)
}

// ApplyAclPolicyEdits, a role's range chosen where the fewest addresses are held by held's count.
func applyAclPolicyEdits(source []byte, edits []*AclPolicyEdit, held func(hosts aclRoleRange) int) (*AclPolicyEdited, error) {
	if _, err := ParseAclPolicy(source); err != nil {
		return nil, errors.Join(errAclPolicyEditDocument, err)
	}
	scanner, top, err := newAclHujsonEditScanner(source, errAclPolicyEditDocument)
	if err != nil {
		return nil, err
	}
	self := &aclPolicyEditor{
		source: source, scanner: scanner, top: top, lists: map[string]*aclPolicyEditList{}, added: map[string][]*aclEditItem{},
		edited: &AclPolicyEdited{written: map[string]map[int]int{}}, indentation: []byte("  "), held: held,
	}
	if 0 < len(top.members) {
		line := source[bytes.LastIndexByte(source[:top.members[0].keyStart], '\n')+1 : top.members[0].keyStart]
		if len(bytes.TrimSpace(line)) == 0 {
			self.indentation = line
		}
	}
	for i, edit := range edits {
		if err := self.apply(i, edit); err != nil {
			return nil, err
		}
	}
	if len(self.edited.Conflicts) != 0 || len(self.edited.Refusals) != 0 {
		return self.edited, nil
	}
	document, err := self.document()
	if err != nil {
		return nil, err
	}
	if _, err := ParseAclPolicy(document); err != nil {
		if len(edits) == 1 && edits[0] != nil && (edits[0].Rule != nil || edits[0].Role != nil) {
			// each field is good by itself, and they do not go together
			self.refuse(0, "", "", AclPolicyRefusedRule, err)
			return self.edited, nil
		}
		if edit := aclPolicyEditRefused(source, edits, held); 0 <= edit {
			self.refuse(edit, "", "", AclPolicyRefusedRule, err)
			return self.edited, nil
		}
		return nil, errors.Join(errAclPolicyEditDocument, err)
	}
	for _, list := range aclPolicyRuleLists {
		written := map[int]int{}
		if edited := self.lists[list.key]; edited != nil {
			for item, edit := range edited.writers {
				if place := edited.place(item); 0 <= place {
					written[place] = edit
				}
			}
		}
		self.edited.written[list.kind] = written
	}
	if tests := self.lists["tests"]; tests != nil {
		for _, item := range tests.items {
			index := slices.IndexFunc(tests.first, func(first aclPolicyEditFirst) bool { return first.item == item })
			self.edited.tests = append(self.edited.tests, AclPolicyEditAt{Index: index, Text: tests.first[index].text})
		}
	}
	self.edited.Document = document
	return self.edited, nil
}

// The first edit of a rule or a role that the readers refuse by itself, -1 for none.
func aclPolicyEditRefused(source []byte, edits []*AclPolicyEdit, held func(hosts aclRoleRange) int) int {
	for i, edit := range edits {
		if edit == nil || edit.Rule == nil && edit.Role == nil {
			continue
		}
		if alone, err := applyAclPolicyEdits(source, []*AclPolicyEdit{edit}, held); err == nil && len(alone.Refusals) != 0 {
			return i
		}
	}
	return -1
}

// The source with each changed list put back in its place.
func (self *aclPolicyEditor) document() ([]byte, error) {
	changed, missing := []*aclPolicyEditList{}, []*aclPolicyEditList{}
	for _, list := range self.lists {
		switch {
		case !list.changed:
		case list.missing:
			missing = append(missing, list)
		default:
			changed = append(changed, list)
		}
	}
	// from the end, so that no offset before a list moves
	slices.SortFunc(changed, func(a *aclPolicyEditList, b *aclPolicyEditList) int { return b.open - a.open })
	document := slices.Clone(self.source)
	for _, list := range changed {
		document = slices.Concat(document[:list.open+1], list.bytes(), document[list.close:])
	}
	slices.SortFunc(missing, func(a *aclPolicyEditList, b *aclPolicyEditList) int { return strings.Compare(a.key, b.key) })
	for _, list := range missing {
		_, top, err := newAclHujsonEditScanner(document, errAclPolicyEditDocument)
		if err != nil {
			return nil, err
		}
		brackets := []byte("[]")
		if list.key == "groups" || list.key == "tagOwners" {
			brackets = []byte("{}")
		}
		members := top.editList(document)
		value := slices.Concat(brackets[:1], list.bytes(), brackets[1:])
		members.add(len(members.items), aclHujsonEditMemberText(list.key, value), true, nil)
		document = slices.Concat(document[:top.open+1], members.bytes(), document[top.close:])
	}
	return document, nil
}

// Makes the edit at place i. An error is a document that can't be edited; what is wrong with the edit alone is noted.
func (self *aclPolicyEditor) apply(i int, edit *AclPolicyEdit) error {
	if edit == nil {
		return errAclPolicyEditDocument
	}
	switch edit.Act {
	case AclPolicyEditRuleAdd, AclPolicyEditRuleSet, AclPolicyEditRuleRemove, AclPolicyEditRuleMove:
		return self.applyRule(i, edit)
	case AclPolicyEditGroupAdd, AclPolicyEditGroupRemove, AclPolicyEditPersonAdd, AclPolicyEditPersonRemove:
		return self.applyGroup(i, edit)
	case AclPolicyEditPersonDrop:
		return self.applyDrop(i, edit)
	case AclPolicyEditCheckRemove:
		return self.applyCheck(i, edit)
	case AclPolicyEditRoleAdd, AclPolicyEditRoleSet, AclPolicyEditRoleRemove, AclPolicyEditRoleRange, AclPolicyEditRoleDirectory:
		return self.applyRole(i, edit)
	}
	return fmt.Errorf("%w: an edit of no kind", errAclPolicyEditDocument)
}

// Adds, changes, moves or takes out one rule.
func (self *aclPolicyEditor) applyRule(i int, edit *AclPolicyEdit) error {
	fields := aclPolicyRuleFieldsOf[edit.Kind]
	if fields == nil {
		return fmt.Errorf("%w: a list of no kind", errAclPolicyEditDocument)
	}
	key := "grants"
	if edit.Kind == TeamAccessRuleRequest {
		key = "requests"
	}
	list, err := self.list(key, false)
	if err != nil {
		return err
	}
	var item *aclEditItem
	if edit.Act != AclPolicyEditRuleAdd {
		if item = self.named(edit.Kind, edit.At, list); item == nil || list.place(item) < 0 {
			self.conflict(i)
			return nil
		}
	}
	switch edit.Act {
	case AclPolicyEditRuleAdd:
		if !self.fieldsFit(i, edit.Kind, edit.Rule) {
			return nil
		}
		text := aclPolicyRuleText(edit.Kind, edit.Rule)
		place := len(list.items)
		if edit.After != nil {
			if at := self.below(edit, list); 0 <= at {
				place = at
			}
		}
		item = list.add(place, text, true, self.indentation)
		self.added[edit.Kind] = append(self.added[edit.Kind], item)
		list.changed, list.writers[item] = true, i
		self.change(AclPolicyEditChange{Act: edit.Act, Edit: i, Kind: edit.Kind, After: item.shown()})
	case AclPolicyEditRuleSet:
		if !self.fieldsFit(i, edit.Kind, edit.Rule) {
			return nil
		}
		text, err := aclPolicyRuleSet(item.text, edit.Kind, edit.Rule)
		if err != nil {
			return err
		}
		if bytes.Equal(text, item.text) {
			return nil
		}
		before := item.shown()
		item.text = text
		list.changed, list.writers[item] = true, i
		self.change(AclPolicyEditChange{Act: edit.Act, Edit: i, Kind: edit.Kind, Before: before, After: item.shown()})
	case AclPolicyEditRuleRemove:
		taken := list.take(list.place(item))
		list.changed = true
		self.change(AclPolicyEditChange{Act: edit.Act, Edit: i, Kind: edit.Kind, Before: taken.shown()})
	case AclPolicyEditRuleMove:
		from, to := list.place(item), -1
		if edit.After != nil {
			to = self.below(edit, list)
		}
		if to < 0 || to == from || to == from+1 {
			// below a rule that is gone, or where it stands
			return nil
		}
		if from < to {
			to -= 1
		}
		taken := list.take(from)
		list.put(to, taken)
		moved := list.items[to]
		if writer, wrote := list.writers[item]; wrote {
			list.writers[moved] = writer
		}
		for k := range list.first {
			if list.first[k].item == item {
				list.first[k].item = moved
			}
		}
		for k, added := range self.added[edit.Kind] {
			if added == item {
				self.added[edit.Kind][k] = moved
			}
		}
		list.changed = true
		self.change(AclPolicyEditChange{Act: edit.Act, Edit: i, Kind: edit.Kind, Before: taken.shown(), After: moved.shown()})
	}
	return nil
}

// The place right below the rule that edit.After names, -1 where it stands no more.
func (self *aclPolicyEditor) below(edit *AclPolicyEdit, list *aclPolicyEditList) int {
	if edit.After.Added <= 0 && edit.After.Index < 0 {
		return 0
	}
	if item := self.named(edit.Kind, edit.After, list); item != nil {
		if place := list.place(item); 0 <= place {
			return place + 1
		}
	}
	return -1
}

// The rule that at names, one that these edits added among them, nil for none.
func (self *aclPolicyEditor) named(kind string, at *AclPolicyEditAt, list *aclPolicyEditList) *aclEditItem {
	if at == nil || at.Added <= 0 {
		return list.find(at)
	}
	if added := self.added[kind]; at.Added <= len(added) {
		return added[at.Added-1]
	}
	return nil
}

// Whether each of the rule's fields is one that its place takes, each that is not refused.
func (self *aclPolicyEditor) fieldsFit(i int, kind string, rule *AclPolicyRuleFields) bool {
	if rule == nil {
		self.refuse(i, "", "", AclPolicyRefusedEmpty, nil)
		return false
	}
	fits := true
	refuse := func(field string, value string, reason string, err error) {
		fits = false
		self.refuse(i, field, value, reason, err)
	}
	for _, field := range aclPolicyRuleFieldsOf[kind] {
		if field.list == nil {
			continue
		}
		texts := field.list(rule)
		if len(texts) == 0 && slices.Contains([]string{"src", "dst", "allow", "approver"}, field.name) {
			refuse(field.name, "", AclPolicyRefusedEmpty, nil)
		}
		for _, text := range texts {
			if _, err := field.parse(text); err != nil {
				reason := AclPolicyRefusedText
				if aclPolicyTextIsSelector(text) {
					reason = AclPolicyRefusedPlace
				}
				refuse(field.name, text, reason, err)
				break
			}
		}
	}
	if rule.ExpiresMs < 0 || rule.Approvers < 0 || rule.MaxExpiryMs < 0 || rule.MaxExpiryMs%time.Minute.Milliseconds() != 0 {
		refuse("", "", AclPolicyRefusedText, nil)
	}
	return fits
}

// Whether text is a selector that some other place takes.
func aclPolicyTextIsSelector(text string) bool {
	for _, position := range []aclPosition{aclPositionSrc, aclPositionDst, aclPositionApprover} {
		if _, err := parseAclSelector(text, position); err == nil {
			return true
		}
	}
	return false
}

// A new rule's text: one line, each field that it has. The fields fit (fieldsFit).
func aclPolicyRuleText(kind string, rule *AclPolicyRuleFields) []byte {
	members := [][]byte{}
	for _, field := range aclPolicyRuleFieldsOf[kind] {
		value := []byte(nil)
		if field.list != nil {
			if texts := field.list(rule); 0 < len(texts) {
				value = aclPolicyListText(field, texts)
			}
		} else {
			value = field.value(rule)
		}
		if value != nil {
			members = append(members, aclHujsonEditMemberText(field.key, value))
		}
	}
	return slices.Concat([]byte("{ "), bytes.Join(members, []byte(", ")), []byte(" }"))
}

// A list's text of the canonical forms of texts, each once.
func aclPolicyListText(field aclPolicyRuleField, texts []string) []byte {
	entries, written := [][]byte{}, []string{}
	for _, text := range texts {
		means, err := field.parse(text)
		if err != nil {
			continue
		}
		if len(means) == 1 {
			text = means[0]
		}
		if !slices.Contains(written, text) {
			written, entries = append(written, text), append(entries, aclHujsonEditString(text))
		}
	}
	return slices.Concat([]byte("["), bytes.Join(entries, []byte(", ")), []byte("]"))
}

// The rule at text with the fields that differ from rule's changed, and every other byte as it was.
func aclPolicyRuleSet(text []byte, kind string, rule *AclPolicyRuleFields) ([]byte, error) {
	now, err := aclPolicyFieldsOfText(text, kind)
	if err != nil {
		return nil, err
	}
	for _, field := range aclPolicyRuleFieldsOf[kind] {
		// each change moves what follows it
		scanner, object, err := newAclHujsonEditScanner(text, errAclPolicyEditDocument)
		if err != nil {
			return nil, err
		}
		index := slices.IndexFunc(object.members, func(member aclHujsonEditMember) bool { return member.key == field.key })
		var value []byte
		if field.list != nil {
			wants, has := aclPolicyMeanings(field, field.list(rule)), aclPolicyMeanings(field, field.list(now))
			if aclPolicySameTexts(wants, has) {
				continue
			}
			switch {
			case len(wants) == 0:
			case index < 0:
				value = aclPolicyListText(field, field.list(rule))
			default:
				if value, err = aclPolicyListSet(scanner, text, object.members[index], field, wants); err != nil {
					return nil, err
				}
			}
		} else {
			if value = field.value(rule); bytes.Equal(value, field.value(now)) {
				continue
			}
		}
		switch {
		case value != nil && 0 <= index:
			text = slices.Concat(text[:object.members[index].valueStart], value, text[object.members[index].valueEnd:])
		case value != nil:
			members := object.editList(text)
			members.add(len(members.items), aclHujsonEditMemberText(field.key, value), false, nil)
			text = slices.Concat(text[:object.open+1], members.bytes(), text[object.close:])
		case 0 <= index:
			members := object.editList(text)
			members.take(index)
			text = slices.Concat(text[:object.open+1], members.bytes(), text[object.close:])
		}
	}
	return text, nil
}

// What the texts of a list mean, each once.
func aclPolicyMeanings(field aclPolicyRuleField, texts []string) []string {
	meanings := []string{}
	for _, text := range texts {
		means, err := field.parse(text)
		if err != nil {
			continue
		}
		for _, meaning := range means {
			if !slices.Contains(meanings, meaning) {
				meanings = append(meanings, meaning)
			}
		}
	}
	return meanings
}

// Whether both hold the same entries, in whatever order.
func aclPolicySameTexts(a []string, b []string) bool {
	return len(a) == len(b) && !slices.ContainsFunc(a, func(text string) bool { return !slices.Contains(b, text) })
}

// The list of member with the entries that wants doesn't hold taken out and the rest of wants added.
func aclPolicyListSet(scanner *aclHujsonEditScanner, text []byte, member aclHujsonEditMember, field aclPolicyRuleField, wants []string) ([]byte, error) {
	list, _, _, err := scanner.editArray(text, member.valueStart)
	if err != nil {
		return nil, err
	}
	has := []string{}
	for i := 0; i < len(list.items); {
		entry := ""
		if err := json.Unmarshal(list.items[i].text, &entry); err != nil {
			return nil, errAclPolicyEditDocument
		}
		means, err := field.parse(entry)
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(means, func(meaning string) bool { return !slices.Contains(wants, meaning) }) {
			list.take(i)
			continue
		}
		has = append(has, means...)
		i += 1
	}
	for _, want := range wants {
		if !slices.Contains(has, want) {
			list.add(len(list.items), aclHujsonEditString(want), false, nil)
		}
	}
	return slices.Concat([]byte("["), list.bytes(), []byte("]")), nil
}

// The fields of the one rule at text, which the readers took: an ip: name stays the name, since the hosts it is one of
// stand elsewhere in the document.
func aclPolicyFieldsOfText(text []byte, kind string) (*AclPolicyRuleFields, error) {
	_, object, err := newAclHujsonEditScanner(text, errAclPolicyEditDocument)
	if err != nil {
		return nil, err
	}
	read := struct {
		Id        string   `json:"id"`
		Note      string   `json:"note"`
		Src       []string `json:"src"`
		Dst       []string `json:"dst"`
		Allow     []string `json:"allow"`
		Ip        []string `json:"ip"`
		Via       []string `json:"via"`
		Expires   string   `json:"expires"`
		Approver  []string `json:"approver"`
		Approvers int      `json:"approvers"`
		MaxExpiry string   `json:"maxExpiry"`
	}{}
	standard, err := aclStandardizeHujson(text[object.open : object.close+1])
	if err != nil {
		return nil, errors.Join(errAclPolicyEditDocument, err)
	}
	if err := json.Unmarshal(standard, &read); err != nil {
		return nil, errAclPolicyEditDocument
	}
	fields := &AclPolicyRuleFields{Id: read.Id, Note: read.Note, Src: read.Src, Dst: read.Dst, Allow: read.Allow, Ports: read.Ip, Via: read.Via,
		Approver: read.Approver, Approvers: read.Approvers}
	for _, field := range aclPolicyRuleFieldsOf[kind] {
		if field.list == nil {
			continue
		}
		for _, entry := range field.list(fields) {
			if _, err := field.parse(entry); err != nil {
				return nil, errors.Join(errAclPolicyEditDocument, err)
			}
		}
	}
	if read.Expires != "" {
		expires, err := time.Parse(time.RFC3339, read.Expires)
		if err != nil {
			return nil, errAclPolicyEditDocument
		}
		fields.ExpiresMs = expires.UnixMilli()
	}
	if kind == TeamAccessRuleRequest {
		maxExpiry := DefaultAclPolicySettings().MaxExpiryDefault
		if read.MaxExpiry != "" {
			if maxExpiry, err = parseAclMaxExpiry(read.MaxExpiry); err != nil {
				return nil, errors.Join(errAclPolicyEditDocument, err)
			}
		}
		fields.MaxExpiryMs, fields.Approvers = maxExpiry.Milliseconds(), max(fields.Approvers, 1)
		if fields.Approver == nil {
			fields.Approver = []string{"autogroup:self"}
		}
	}
	return fields, nil
}

// The groups block's entry for group, nil for none, with its people.
func (self *aclPolicyEditor) groupEntry(list *aclPolicyEditList, group string) (*aclEditItem, *aclEditList, int, error) {
	for _, item := range list.items {
		// a member's text by itself reads as an object of one
		text := slices.Concat([]byte("{"), item.text, []byte("}"))
		scanner, object, err := newAclHujsonEditScanner(text, errAclPolicyEditDocument)
		if err != nil {
			return nil, nil, 0, err
		}
		if len(object.members) != 1 || object.members[0].key != group {
			continue
		}
		people, open, _, err := scanner.editArray(text, object.members[0].valueStart)
		if err != nil {
			return nil, nil, 0, err
		}
		return item, people, open - 1, nil
	}
	return nil, nil, 0, nil
}

// The place of email among people, whatever its spelling, -1 for none.
func aclPolicyPersonPlace(people *aclEditList, email string) int {
	return slices.IndexFunc(people.items, func(item *aclEditItem) bool {
		text := ""
		if err := json.Unmarshal(item.text, &text); err != nil {
			return false
		}
		held, err := parseAclSelector(text, aclPositionGroupMember)
		return err == nil && held.Name == email
	})
}

// Adds or takes out a group, or one person of it.
func (self *aclPolicyEditor) applyGroup(i int, edit *AclPolicyEdit) error {
	group, err := parseAclSelector(edit.Group, aclPositionSrc)
	if err != nil || group.Kind != AclSelectorGroup {
		self.refuse(i, "group", edit.Group, AclPolicyRefusedText, err)
		return nil
	}
	if strings.Contains(group.Name, "@") {
		self.refuse(i, "group", edit.Group, AclPolicyRefusedDirectory, nil)
		return nil
	}
	list, err := self.list("groups", true)
	if err != nil {
		return err
	}
	item, people, open, err := self.groupEntry(list, group.String())
	if err != nil {
		return err
	}
	switch edit.Act {
	case AclPolicyEditGroupAdd:
		if item != nil {
			return nil
		}
		text := aclHujsonEditMemberText(group.String(), []byte("[]"))
		list.add(len(list.items), text, true, self.indentation)
		list.changed = true
		self.change(AclPolicyEditChange{Act: edit.Act, Edit: i, Group: group.String()})
		return nil
	case AclPolicyEditGroupRemove:
		if item == nil {
			return nil
		}
		_, roles, err := self.roles()
		if err != nil {
			return err
		}
		if slices.ContainsFunc(roles, func(role *AclOwnRole) bool { return role.Group == group.String() }) {
			self.refuse(i, "group", group.String(), AclPolicyRefusedRole, nil)
			return nil
		}
		taken := list.take(list.place(item))
		list.changed = true
		self.change(AclPolicyEditChange{Act: edit.Act, Edit: i, Group: group.String(), Before: taken.shown()})
		return nil
	}
	person, err := parseAclUser(edit.Email)
	if err != nil {
		self.refuse(i, "email", edit.Email, AclPolicyRefusedText, err)
		return nil
	}
	if item == nil {
		if edit.Act == AclPolicyEditPersonAdd {
			// somebody took the group out meanwhile
			self.conflict(i)
		}
		return nil
	}
	place := aclPolicyPersonPlace(people, person.Name)
	if (0 <= place) == (edit.Act == AclPolicyEditPersonAdd) {
		// it stands so already
		return nil
	}
	if place < 0 {
		people.add(len(people.items), aclHujsonEditString(person.Name), false, nil)
	} else {
		people.take(place)
	}
	item.text = slices.Concat(item.text[:open+1], people.bytes(), []byte("]"))
	list.changed = true
	self.change(AclPolicyEditChange{Act: edit.Act, Edit: i, Group: group.String(), Email: person.Name})
	return nil
}

// Takes an address out of everything that these edits reach.
func (self *aclPolicyEditor) applyDrop(i int, edit *AclPolicyEdit) error {
	person, err := parseAclUser(edit.Email)
	if err != nil {
		self.refuse(i, "email", edit.Email, AclPolicyRefusedText, err)
		return nil
	}
	for _, key := range []string{"groups", "tagOwners"} {
		list, err := self.list(key, true)
		if err != nil {
			return err
		}
		for _, item := range list.items {
			text := slices.Concat([]byte("{"), item.text, []byte("}"))
			scanner, object, err := newAclHujsonEditScanner(text, errAclPolicyEditDocument)
			if err != nil || len(object.members) != 1 {
				return errAclPolicyEditDocument
			}
			people, open, _, err := scanner.editArray(text, object.members[0].valueStart)
			if err != nil {
				return err
			}
			place := aclPolicyPersonPlace(people, person.Name)
			if place < 0 {
				continue
			}
			people.take(place)
			item.text = slices.Concat(item.text[:open], people.bytes(), []byte("]"))
			list.changed = true
			self.change(AclPolicyEditChange{Act: AclPolicyEditPersonRemove, Edit: i, Group: object.members[0].key, Email: person.Name})
		}
	}
	for _, rules := range aclPolicyRuleLists {
		list, err := self.list(rules.key, false)
		if err != nil {
			return err
		}
		if err := self.dropFromRules(i, rules.kind, list, person); err != nil {
			return err
		}
	}
	return self.dropFromTests(i, person)
}

// Takes person out of the rules of list, and out of the list each rule that has nobody left.
func (self *aclPolicyEditor) dropFromRules(i int, kind string, list *aclPolicyEditList, person AclSelector) error {
	named := person.String()
	for _, item := range slices.Clone(list.items) {
		if !bytes.Contains(item.text, []byte("@")) {
			continue
		}
		fields, err := aclPolicyFieldsOfText(item.text, kind)
		if err != nil {
			return err
		}
		without := *fields
		for _, field := range aclPolicyRuleFieldsOf[kind] {
			// an address may be written in any case
			meanings := func(texts *[]string) { *texts = aclPolicyMeanings(field, *texts) }
			switch field.name {
			case "src":
				meanings(&without.Src)
			case "dst":
				meanings(&without.Dst)
			case "via":
				meanings(&without.Via)
			case "approver":
				meanings(&without.Approver)
			}
		}
		names, empty := false, false
		for _, texts := range []*[]string{&without.Src, &without.Dst, &without.Via, &without.Approver} {
			if slices.Contains(*texts, named) {
				names = true
				*texts = slices.DeleteFunc(slices.Clone(*texts), func(text string) bool { return text == named })
				empty = empty || len(*texts) == 0
			}
		}
		if !names {
			continue
		}
		list.changed = true
		if empty {
			taken := list.take(list.place(item))
			self.change(AclPolicyEditChange{Act: AclPolicyEditRuleRemove, Edit: i, Kind: kind, Before: taken.shown()})
			continue
		}
		before := item.shown()
		if item.text, err = aclPolicyRuleSet(item.text, kind, &without); err != nil {
			return err
		}
		list.writers[item] = i
		self.change(AclPolicyEditChange{Act: AclPolicyEditRuleSet, Edit: i, Kind: kind, Before: before, After: item.shown()})
	}
	return nil
}

// Takes out the tests of person, and the checks over them.
func (self *aclPolicyEditor) dropFromTests(i int, person AclSelector) error {
	list, err := self.list("tests", false)
	if err != nil {
		return err
	}
	for _, item := range slices.Clone(list.items) {
		scanner, object, err := newAclHujsonEditScanner(item.text, errAclPolicyEditDocument)
		if err != nil {
			return err
		}
		member := object.member("src")
		source := ""
		if member == nil || json.Unmarshal(item.text[member.valueStart:member.valueEnd], &source) != nil {
			return errAclPolicyEditDocument
		}
		if selector, err := parseAclSelector(source, aclPositionTestSrc); err == nil && selector == person {
			taken := list.take(list.place(item))
			list.changed = true
			self.change(AclPolicyEditChange{Act: AclPolicyEditCheckRemove, Edit: i, Before: taken.shown()})
			continue
		}
		for _, key := range []string{"accept", "deny"} {
			member := object.member(key)
			if member == nil {
				continue
			}
			checks, _, _, err := scanner.editArray(item.text, member.valueStart)
			if err != nil {
				return err
			}
			for _, check := range checks.items {
				text := ""
				if json.Unmarshal(check.text, &text) != nil {
					return errAclPolicyEditDocument
				}
				parsed, err := parseAclPolicyCheck(text)
				if err == nil && parsed.Resource.Kind == AclResourceSubject && parsed.Resource.Subject == person {
					if err := self.takeCheck(i, list, item, key, text); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

// Takes one line out of a test of the policy, and the test with its last one.
func (self *aclPolicyEditor) applyCheck(i int, edit *AclPolicyEdit) error {
	list, err := self.list("tests", false)
	if err != nil {
		return err
	}
	item := list.find(edit.At)
	if item == nil || !slices.Contains([]string{"accept", "deny", "src"}, edit.List) {
		self.conflict(i)
		return nil
	}
	if edit.List == "src" {
		if place := list.place(item); 0 <= place {
			taken := list.take(place)
			list.changed = true
			self.change(AclPolicyEditChange{Act: edit.Act, Edit: i, Before: taken.shown()})
		}
		return nil
	}
	return self.takeCheck(i, list, item, edit.List, edit.Check)
}

// Takes one check out of its test, and the test out of the document once it checks nothing. One that is gone already
// changes nothing.
func (self *aclPolicyEditor) takeCheck(i int, list *aclPolicyEditList, item *aclEditItem, key string, check string) error {
	if list.place(item) < 0 {
		return nil
	}
	first := item.text
	scanner, object, err := newAclHujsonEditScanner(item.text, errAclPolicyEditDocument)
	if err != nil {
		return err
	}
	index := slices.IndexFunc(object.members, func(member aclHujsonEditMember) bool { return member.key == key })
	if index < 0 {
		return nil
	}
	checks, open, close, err := scanner.editArray(item.text, object.members[index].valueStart)
	if err != nil {
		return err
	}
	place := slices.IndexFunc(checks.items, func(held *aclEditItem) bool {
		text := ""
		return json.Unmarshal(held.text, &text) == nil && text == check
	})
	if place < 0 {
		return nil
	}
	list.changed = true
	before := item.shown()
	if 1 < len(checks.items) {
		checks.take(place)
		item.text = slices.Concat(first[:open+1], checks.bytes(), first[close:])
	} else {
		members := object.editList(item.text)
		members.take(index)
		if !slices.ContainsFunc(object.members, func(member aclHujsonEditMember) bool {
			return member.key != key && (member.key == "accept" || member.key == "deny")
		}) {
			taken := list.take(list.place(item))
			self.change(AclPolicyEditChange{Act: AclPolicyEditCheckRemove, Edit: i, Before: taken.shown()})
			return nil
		}
		item.text = slices.Concat(first[:object.open+1], members.bytes(), first[object.close:])
	}
	self.change(AclPolicyEditChange{Act: AclPolicyEditCheckRemove, Edit: i, Before: before, After: item.shown()})
	return nil
}
