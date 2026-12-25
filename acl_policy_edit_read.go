//go:build !ios_extension && !sidecar_http

// The policy's own text for a page that draws its rules (TeamAccess; DESIGN-UI TM7): each rule's and test's exact source,
// by which an edit names it (acl_policy_edit.go), the comment above it, and what the document holds that no page draws, so
// that the page can say so.

package sidecar

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
)

// The document's blocks that a page draws whole.
var aclPolicyDrawnParts = []string{"groups", "grants", "requests", "tests"}

// A test of the document.
type TeamAccessTest struct {
	Index int `json:"index"`
	// its exact source
	Text string `json:"text"`
	Src  string `json:"src"`
	// what the policy must let Src do, and must not
	Accept []string `json:"accept,omitempty"`
	Deny   []string `json:"deny,omitempty"`
}

// Who saved the newest config head that is in force, and when.
type TeamAccessSaved struct {
	TimeMs    int64 `json:"time_ms"`
	SidecarId Id    `json:"sidecar_id"`
	// nil for a device that is nobody's
	MemberId *Id `json:"member_id,omitempty"`
}

// The tests of source, in its order.
func aclPolicyTestSources(source []byte) ([]*TeamAccessTest, error) {
	scanner, top, err := newAclHujsonEditScanner(source, errAclPolicyEditDocument)
	if err != nil {
		return nil, err
	}
	member := top.member("tests")
	if member == nil {
		return nil, nil
	}
	array, err := scanner.array(member.valueStart)
	if err != nil {
		return nil, err
	}
	tests := make([]*TeamAccessTest, 0, len(array.elements))
	for i, element := range array.elements {
		test := &TeamAccessTest{Index: i, Text: string(source[element.start:element.end])}
		read := struct {
			Src    string   `json:"src"`
			Accept []string `json:"accept"`
			Deny   []string `json:"deny"`
		}{}
		if err := json.Unmarshal(scanner.text[element.start:element.end], &read); err != nil {
			return nil, errAclPolicyEditDocument
		}
		test.Src, test.Accept, test.Deny = read.Src, read.Accept, read.Deny
		tests = append(tests, test)
	}
	return tests, nil
}

// Adds the document's own text to an access: nothing on a network with no document.
func (self *TeamAccess) openSource(source []byte) error {
	if !self.HasDocument || source == nil {
		return nil
	}
	rules, err := aclPolicyRuleSources(source)
	if err != nil {
		return err
	}
	for _, rule := range self.Rules {
		if held := rules[rule.Kind]; rule.Index < len(held) {
			rule.Text, rule.Comment, rule.Kept = held[rule.Index].text, held[rule.Index].comment, held[rule.Index].kept
		}
	}
	if self.Tests, err = aclPolicyTestSources(source); err != nil {
		return err
	}
	_, top, err := newAclHujsonEditScanner(source, errAclPolicyEditDocument)
	if err != nil {
		return err
	}
	for _, member := range top.members {
		if !slices.Contains(aclPolicyDrawnParts, member.key) {
			self.Kept = append(self.Kept, member.key)
		}
	}
	return nil
}

// Who saved the head in force, nil where the retained log doesn't say.
func teamAccessSaved(state *ConfigState) *TeamAccessSaved {
	entries := AclLog(state)
	if len(entries) == 0 {
		return nil
	}
	last := entries[len(entries)-1]
	saved := &TeamAccessSaved{TimeMs: last.TimeMs, SidecarId: last.SignerSidecarId}
	if admission := state.Sidecar(last.SignerSidecarId); admission != nil && admission.MemberId != (Id{}) {
		memberId := admission.MemberId
		saved.MemberId = &memberId
	}
	return saved
}

// The field of a list of rules by the name that a page and AclPolicyEditRefusal give it, nil for none.
func aclPolicyRuleFieldNamed(kind string, name string) *aclPolicyRuleField {
	for i, field := range aclPolicyRuleFieldsOf[kind] {
		if field.name == name {
			return &aclPolicyRuleFieldsOf[kind][i]
		}
	}
	return nil
}

// What a field of a rule takes without a name of the network's: the autogroups that fit it, everything for dst, and the
// actions for allow. In order, for a page to offer.
func AclPolicyRuleWords(kind string, name string) []string {
	field := aclPolicyRuleFieldNamed(kind, name)
	if field == nil || field.list == nil {
		return nil
	}
	words := []string{}
	add := func(texts ...string) {
		for _, text := range texts {
			if means, err := field.parse(text); err == nil && len(means) == 1 {
				words = append(words, text)
			}
		}
	}
	switch name {
	case "allow":
		add(slices.Sorted(maps.Keys(aclNameActions))...)
		add(slices.Sorted(maps.Keys(aclComputeNameActions))...)
		return slices.Compact(slices.Sorted(slices.Values(words)))
	case "ports":
		return words
	case "dst":
		add("*")
	}
	for _, autogroup := range slices.Sorted(maps.Keys(aclNameAutogroups)) {
		add("autogroup:" + autogroup)
	}
	return words
}

// One entry of a rule's field as the policy writes it, or why it can't stand there. No network is asked: whether a group,
// a tag or a person of that name exists is the plan's to say.
func AclPolicyRulePart(kind string, name string, text string) (string, *AclPolicyEditRefusal) {
	field := aclPolicyRuleFieldNamed(kind, name)
	if field == nil || field.list == nil {
		return "", &AclPolicyEditRefusal{Field: name, Value: text, Reason: AclPolicyRefusedPlace}
	}
	text = strings.TrimSpace(text)
	means, err := field.parse(text)
	switch {
	case err != nil:
		reason := AclPolicyRefusedText
		if aclPolicyTextIsSelector(text) {
			reason = AclPolicyRefusedPlace
		}
		return "", &AclPolicyEditRefusal{Field: name, Value: text, Reason: reason, Text: err.Error()}
	case len(means) == 1:
		return means[0], nil
	}
	return text, nil
}

// Why no policy takes rule as it stands, nil where one may. It reads the rule alone, as AclPolicyRulePart does.
func CheckAclPolicyRule(kind string, rule *AclPolicyRuleFields) *AclPolicyEditRefusal {
	list := "grants"
	if kind == TeamAccessRuleRequest {
		list = "requests"
	}
	editor := &aclPolicyEditor{edited: &AclPolicyEdited{}}
	if aclPolicyRuleFieldsOf[kind] == nil || !editor.fieldsFit(0, kind, rule) {
		if len(editor.edited.Refusals) != 0 {
			return editor.edited.Refusals[0]
		}
		return &AclPolicyEditRefusal{Reason: AclPolicyRefusedRule}
	}
	if slices.ContainsFunc(rule.Dst, func(text string) bool { return strings.HasPrefix(text, "ip:") }) {
		// a name of the document's hosts, which this rule alone doesn't have
		return nil
	}
	source := slices.Concat([]byte(`{"`+list+`": [`), aclPolicyRuleText(kind, rule), []byte("]}"))
	if _, err := ParseAclPolicy(source); err != nil {
		return &AclPolicyEditRefusal{Reason: AclPolicyRefusedRule, Text: err.Error()}
	}
	return nil
}
