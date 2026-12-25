//go:build !sidecar_http && !ios_extension

// Edits in the policy's own text (acl_policy_edit.go): each changes what it says and leaves every other byte, a rule that
// somebody else changed is a conflict, and an address leaves everything that names it. A thousand rules take one pass.

package sidecar

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// A policy as a person writes one, with comments, spacing of its own, trailing commas and blocks that no page draws.
const testAclEditPolicy = `// the team's policy, kept by the network group
{
  "groups": {
    "group:design": ["dana@team.example" /* the lead */, "Sam@team.example"], // two people
    "group:empty":  [],
  },
  "tagOwners": { "tag:db": ["autogroup:admin", "dana@team.example"], "tag:ci": ["autogroup:admin"] },
  "hosts": { "office": "10.20.0.0/16" }, // the office's network
  "grants": [
    // the database, asked for by Dana
    { "id": "db", "src": ["group:design"], "dst": ["tag:db"], "allow": ["dial"], "ip": ["tcp:8443"], "note": "for the catalog" },
    { "src": ["autogroup:member"],   "dst": ["autogroup:self"], "allow": ["dial"] },   // everyone's own

    /* one person's
       own rule */
    { "src": ["user:dana@team.example"], "dst": ["tag:db"], "allow": ["dial"], "ip": [
        "tcp:22", // a shell
        "tcp:5432",
    ] },

    { "src": ["autogroup:member"],   "dst": ["autogroup:self"], "allow": ["dial"] },
  ],
  "requests": [ { "id": "ask", "src": ["autogroup:member"], "dst": ["tag:db"], "allow": ["dial"], "approver": ["autogroup:admin"], "maxExpiry": "7d" } ],
  "tests": [
    // nobody may lose this one
    { "src": "user:dana@team.example", "accept": ["tag:db#dial"], "deny": ["tag:ci#dial"] },
  ],
}
// the end
`

func testAclEditRules(t *testing.T, source []byte, kind string) []aclPolicyRuleSource {
	t.Helper()
	rules, err := aclPolicyRuleSources(source)
	if err != nil {
		t.Fatal(err)
	}
	return rules[kind]
}

func testAclEdit(t *testing.T, source string, edits ...*AclPolicyEdit) *AclPolicyEdited {
	t.Helper()
	edited, err := ApplyAclPolicyEdits([]byte(source), edits)
	if err != nil {
		t.Fatal(err)
	}
	return edited
}

// The edit of each rule leaves everything outside it as it was, and what the rule says beyond the changed field too.
func TestAclPolicyEditLeavesEveryOtherByte(t *testing.T) {
	for _, kind := range []string{TeamAccessRuleGrant, TeamAccessRuleRequest} {
		for i, rule := range testAclEditRules(t, []byte(testAclEditPolicy), kind) {
			at := &AclPolicyEditAt{Index: i, Text: rule.text}
			fields, err := aclPolicyFieldsOfText([]byte(rule.text), kind)
			if err != nil {
				t.Fatal(err)
			}
			if edited := testAclEdit(t, testAclEditPolicy, &AclPolicyEdit{Act: AclPolicyEditRuleSet, Kind: kind, At: at, Rule: fields}); string(edited.Document) != testAclEditPolicy || len(edited.Changes) != 0 {
				t.Errorf("%s %d as it is: %+v\n%s", kind, i, edited.Changes, edited.Document)
			}
			changed := *fields
			changed.Dst = append(slices.Clone(changed.Dst), "tag:ci")
			edited := testAclEdit(t, testAclEditPolicy, &AclPolicyEdit{Act: AclPolicyEditRuleSet, Kind: kind, At: at, Rule: &changed})
			rules := testAclEditRules(t, edited.Document, kind)
			now, err := aclPolicyFieldsOfText([]byte(rules[i].text), kind)
			if err != nil || !slices.Equal(now.Dst, changed.Dst) || !slices.Equal(now.Ports, fields.Ports) || now.Note != fields.Note {
				t.Errorf("%s %d reads %+v, %v", kind, i, now, err)
			}
			// a rule that is written twice has no place of its own to look for
			if want := strings.Replace(testAclEditPolicy, rule.text, rules[i].text, 1); strings.Count(testAclEditPolicy, rule.text) == 1 && string(edited.Document) != want {
				t.Errorf("%s %d changed more than itself:\n%s", kind, i, edited.Document)
			}
			if strings.Contains(rule.text, "// a shell") && !strings.Contains(rules[i].text, "// a shell") {
				t.Errorf("the comment in the rule is gone: %s", rules[i].text)
			}
		}
	}
}

// A rule goes with its comment as it moves or leaves, the other comments and blocks stay, and what is put back reads as
// it did.
func TestAclPolicyEditMovesAndRemovesRules(t *testing.T) {
	rules := testAclEditRules(t, []byte(testAclEditPolicy), TeamAccessRuleGrant)
	at := func(i int) *AclPolicyEditAt { return &AclPolicyEditAt{Index: i, Text: rules[i].text} }
	order := func(edited *AclPolicyEdited) []string {
		texts := []string{}
		for _, rule := range testAclEditRules(t, edited.Document, TeamAccessRuleGrant) {
			texts = append(texts, rule.text)
		}
		return texts
	}
	kept := func(what string, edited *AclPolicyEdited, comments ...string) {
		t.Helper()
		for _, text := range append(comments, "// the team's policy", "/* the lead */", "// two people", "// the office's network", `"hosts": { "office"`, "// nobody may lose this one", "// the end") {
			if strings.Count(string(edited.Document), text) != 1 {
				t.Errorf("%s: %q stands %d times in\n%s", what, text, strings.Count(string(edited.Document), text), edited.Document)
			}
		}
	}
	first := testAclEdit(t, testAclEditPolicy, &AclPolicyEdit{Act: AclPolicyEditRuleMove, Kind: TeamAccessRuleGrant, At: at(2), After: &AclPolicyEditAt{Index: -1}})
	if texts := order(first); !slices.Equal(texts, []string{rules[2].text, rules[0].text, rules[1].text, rules[3].text}) {
		t.Errorf("moved first: %q", texts)
	}
	kept("moved first", first, "// the database, asked for by Dana", "own rule */", "// everyone's own")
	moved := testAclEditRules(t, first.Document, TeamAccessRuleGrant)
	if !strings.Contains(moved[0].comment, "own rule */") || !strings.Contains(moved[1].comment, "asked for by Dana") {
		t.Errorf("the comments are %q and %q", moved[0].comment, moved[1].comment)
	}

	removed := testAclEdit(t, testAclEditPolicy, &AclPolicyEdit{Act: AclPolicyEditRuleRemove, Kind: TeamAccessRuleGrant, At: at(2)})
	if texts := order(removed); !slices.Equal(texts, []string{rules[0].text, rules[1].text, rules[3].text}) {
		t.Errorf("removed: %q", texts)
	}
	kept("removed", removed, "// the database, asked for by Dana", "// everyone's own")
	if strings.Contains(string(removed.Document), "own rule") || !strings.Contains(removed.Changes[0].Before, "own rule") {
		t.Errorf("its comment stays, and the change is %+v", removed.Changes[0])
	}

	// a comment above two rules that stand directly below each other speaks of both, so it stays with the other one
	both := testAclEdit(t, testAclEditPolicy, &AclPolicyEdit{Act: AclPolicyEditRuleRemove, Kind: TeamAccessRuleGrant, At: at(0)})
	kept("the first of two rules under one comment", both, "// the database, asked for by Dana", "own rule */", "// everyone's own")
	if left := testAclEditRules(t, both.Document, TeamAccessRuleGrant); len(left) != 3 || !strings.Contains(left[0].comment, "asked for by Dana") {
		t.Errorf("the comment of two rules once one of them left: %+v", left)
	}

	// the same rule is written twice: the one at the place goes
	twice := testAclEdit(t, testAclEditPolicy, &AclPolicyEdit{Act: AclPolicyEditRuleRemove, Kind: TeamAccessRuleGrant, At: at(3)})
	if texts := order(twice); !slices.Equal(texts, []string{rules[0].text, rules[1].text, rules[2].text}) {
		t.Errorf("the second of two equal rules: %q", texts)
	}
	kept("the second of two equal rules", twice, "// everyone's own")
}

// Rules that the same edits add are named by their order: put below each other, and moved again.
func TestAclPolicyEditNamesWhatItAdds(t *testing.T) {
	rules := testAclEditRules(t, []byte(testAclEditPolicy), TeamAccessRuleGrant)
	add := func(name string, after *AclPolicyEditAt) *AclPolicyEdit {
		return &AclPolicyEdit{Act: AclPolicyEditRuleAdd, Kind: TeamAccessRuleGrant, After: after,
			Rule: &AclPolicyRuleFields{Id: name, Src: []string{"group:empty"}, Dst: []string{"tag:ci"}, Allow: []string{"dial"}}}
	}
	names := func(edited *AclPolicyEdited) []string {
		names := []string{}
		for _, rule := range testAclEditRules(t, edited.Document, TeamAccessRuleGrant) {
			fields, err := aclPolicyFieldsOfText([]byte(rule.text), TeamAccessRuleGrant)
			if err != nil {
				t.Fatal(err)
			}
			names = append(names, fields.Id)
		}
		return names
	}
	edited := testAclEdit(t, testAclEditPolicy, add("a", &AclPolicyEditAt{Index: 0, Text: rules[0].text}), add("b", &AclPolicyEditAt{Added: 1}), add("c", nil))
	if order := names(edited); !slices.Equal(order, []string{"db", "a", "b", "", "", "", "c"}) {
		t.Errorf("added: %q", order)
	}
	edited = testAclEdit(t, testAclEditPolicy, add("a", nil), add("b", nil),
		&AclPolicyEdit{Act: AclPolicyEditRuleMove, Kind: TeamAccessRuleGrant, At: &AclPolicyEditAt{Added: 2}, After: &AclPolicyEditAt{Index: -1}},
		&AclPolicyEdit{Act: AclPolicyEditRuleMove, Kind: TeamAccessRuleGrant, At: &AclPolicyEditAt{Added: 1}, After: &AclPolicyEditAt{Added: 2}})
	if order := names(edited); !slices.Equal(order, []string{"b", "a", "db", "", "", ""}) {
		t.Errorf("moved after they were added: %q", order)
	}
	if edited := testAclEdit(t, testAclEditPolicy, add("a", nil), &AclPolicyEdit{Act: AclPolicyEditRuleRemove, Kind: TeamAccessRuleGrant, At: &AclPolicyEditAt{Added: 2}}); !slices.Equal(edited.Conflicts, []int{1}) || edited.Document != nil {
		t.Errorf("one that no edit added: %+v", edited)
	}
}

// Somebody else's save in between: an edit of a rule that they changed is a conflict and nothing is written, while an
// edit of any other rule goes into what they saved.
func TestAclPolicyEditOverAnothersSave(t *testing.T) {
	rules := testAclEditRules(t, []byte(testAclEditPolicy), TeamAccessRuleGrant)
	theirs := strings.Replace(testAclEditPolicy, `"tcp:8443"`, `"tcp:9443"`, 1)
	theirs = strings.Replace(theirs, "  \"grants\": [\n", "  \"grants\": [\n    { \"src\": [\"group:empty\"], \"dst\": [\"tag:ci\"], \"allow\": [\"dial\"] },\n", 1)
	mine := &AclPolicyEdit{Act: AclPolicyEditRuleRemove, Kind: TeamAccessRuleGrant, At: &AclPolicyEditAt{Index: 0, Text: rules[0].text}}
	if edited := testAclEdit(t, theirs, mine); !slices.Equal(edited.Conflicts, []int{0}) || edited.Document != nil {
		t.Errorf("a rule that they changed: %+v", edited)
	}
	other := &AclPolicyEdit{Act: AclPolicyEditRuleRemove, Kind: TeamAccessRuleGrant, At: &AclPolicyEditAt{Index: 2, Text: rules[2].text}}
	edited := testAclEdit(t, theirs, other)
	if len(edited.Conflicts) != 0 || !strings.Contains(string(edited.Document), "tcp:9443") || strings.Contains(string(edited.Document), "tcp:5432") {
		t.Errorf("a rule that they left: %+v\n%s", edited, edited.Document)
	}
}

// A group's people, one address out of everything, and a group that is another's to change.
func TestAclPolicyEditOfPeople(t *testing.T) {
	people := func(act string, group string, email string) *AclPolicyEdit {
		return &AclPolicyEdit{Act: act, Group: group, Email: email}
	}
	edited := testAclEdit(t, testAclEditPolicy, people(AclPolicyEditPersonAdd, "group:design", "ivy@team.example"), people(AclPolicyEditPersonRemove, "group:design", "sam@team.example"),
		people(AclPolicyEditPersonAdd, "group:empty", "ivy@team.example"))
	policy, err := ParseAclPolicy(edited.Document)
	if err != nil {
		t.Fatal(err)
	}
	if emails := policy.MemberEmails(); !slices.Contains(emails, "ivy@team.example") || slices.Contains(emails, "sam@team.example") {
		t.Errorf("the policy names %q", emails)
	}
	if !strings.Contains(string(edited.Document), "/* the lead */") || !strings.Contains(string(edited.Document), "// two people") || len(edited.Changes) != 3 {
		t.Errorf("the changes are %d in\n%s", len(edited.Changes), edited.Document)
	}
	if edited := testAclEdit(t, testAclEditPolicy, people(AclPolicyEditPersonAdd, "group:gone", "ivy@team.example")); !slices.Equal(edited.Conflicts, []int{0}) {
		t.Errorf("a group that is gone: %+v", edited)
	}
	if edited := testAclEdit(t, testAclEditPolicy, people(AclPolicyEditPersonAdd, "group:eng@team.example", "ivy@team.example")); len(edited.Refusals) != 1 || edited.Refusals[0].Reason != AclPolicyRefusedDirectory {
		t.Errorf("an identity provider's group: %+v", edited)
	}

	dropped := testAclEdit(t, testAclEditPolicy, &AclPolicyEdit{Act: AclPolicyEditPersonDrop, Email: "Dana@Team.example"})
	if strings.Contains(string(dropped.Document), "dana@") {
		t.Errorf("the address still stands in\n%s", dropped.Document)
	}
	if policy, err = ParseAclPolicy(dropped.Document); err != nil || len(policy.Grants) != 3 || len(policy.Requests) != 1 || slices.Contains(policy.MemberEmails(), "dana@team.example") {
		t.Errorf("without the address: %d grants, %v", len(policy.Grants), err)
	}
}

// What no policy takes is refused with its field, and nothing is written.
func TestAclPolicyEditRefusesWhatNoPolicyTakes(t *testing.T) {
	good := AclPolicyRuleFields{Src: []string{"group:design"}, Dst: []string{"tag:db"}, Allow: []string{"dial"}}
	for name, each := range map[string]struct {
		change func(rule *AclPolicyRuleFields)
		field  string
		reason string
	}{
		"nobody":              {change: func(rule *AclPolicyRuleFields) { rule.Src = nil }, field: "src", reason: AclPolicyRefusedEmpty},
		"no text of a policy": {change: func(rule *AclPolicyRuleFields) { rule.Dst = []string{"the database"} }, field: "dst", reason: AclPolicyRefusedText},
		"an unknown action":   {change: func(rule *AclPolicyRuleFields) { rule.Allow = []string{"everything"} }, field: "allow", reason: AclPolicyRefusedText},
		"a quote in a field":  {change: func(rule *AclPolicyRuleFields) { rule.Src = []string{`group:design"], "dst": ["*`} }, field: "src", reason: AclPolicyRefusedText},
	} {
		rule := good
		each.change(&rule)
		edited := testAclEdit(t, testAclEditPolicy, &AclPolicyEdit{Act: AclPolicyEditRuleAdd, Kind: TeamAccessRuleGrant, Rule: &rule})
		if len(edited.Refusals) == 0 || edited.Refusals[0].Field != each.field || edited.Refusals[0].Reason != each.reason || edited.Document != nil {
			t.Errorf("%s: %+v", name, edited.Refusals)
		}
	}
	// a note is any text, and says nothing but itself
	noted := good
	noted.Note = "\" }, { \"src\": [\"*\"] // \u202e */"
	edited := testAclEdit(t, testAclEditPolicy, &AclPolicyEdit{Act: AclPolicyEditRuleAdd, Kind: TeamAccessRuleGrant, Rule: &noted})
	policy, err := ParseAclPolicy(edited.Document)
	if err != nil || len(policy.Grants) != 5 || policy.Grants[4].Note != noted.Note {
		t.Errorf("a note with the policy's own signs: %v\n%s", err, edited.Document)
	}
}

// A thousand rules with a hundred edits stay one pass over the document for each list, and not one for each edit.
func TestAclPolicyEditOfAThousandRules(t *testing.T) {
	lines := []string{}
	for i := range 1000 {
		lines = append(lines, fmt.Sprintf(`    { "id": "rule-%d", "src": ["group:design"], "dst": ["tag:db"], "allow": ["dial"], "ip": ["tcp:%d"] }, // number %d`, i, i+1, i))
	}
	source := "{\n  \"groups\": { \"group:design\": [] },\n  \"tagOwners\": { \"tag:db\": [\"autogroup:admin\"] },\n  \"grants\": [\n" + strings.Join(lines, "\n") + "\n  ],\n}\n"
	rules := testAclEditRules(t, []byte(source), TeamAccessRuleGrant)
	edits := []*AclPolicyEdit{}
	for i := 0; i < 1000; i += 10 {
		edits = append(edits, &AclPolicyEdit{Act: AclPolicyEditRuleRemove, Kind: TeamAccessRuleGrant, At: &AclPolicyEditAt{Index: i, Text: rules[i].text}})
	}
	start := time.Now()
	edited := testAclEdit(t, source, edits...)
	if took := time.Since(start); 5*time.Second < took {
		t.Errorf("100 edits of 1,000 rules took %s", took)
	}
	if left := testAclEditRules(t, edited.Document, TeamAccessRuleGrant); len(left) != 900 || strings.Count(string(edited.Document), "// number ") != 900 {
		t.Errorf("%d rules are left with %d comments", len(left), strings.Count(string(edited.Document), "// number "))
	}
}

// A rule's key that the page doesn't draw is named to it, and stays as it was written when the rule changes or moves; a
// part of the document that it doesn't draw is named too.
func TestAclPolicyEditKeepsWhatThePageDoesNotDraw(t *testing.T) {
	const kept = `"sock": "sock:ssh", // the shell's socket`
	const source = `{
  "tagOwners": { "tag:db": ["autogroup:admin"], "tag:ci": ["autogroup:admin"] },
  "grants": [
    { "src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"] },
    { "src": ["autogroup:admin"], ` + kept + `
      "dst": ["tag:db"], "allow": ["dial"] },
  ],
  "groups": {},
}
`
	policy, err := ParseAclPolicy([]byte(source))
	if err != nil {
		t.Fatal(err)
	}
	access := &TeamAccess{HasDocument: true}
	for i := range policy.Grants {
		access.Rules = append(access.Rules, &TeamAccessRule{Kind: TeamAccessRuleGrant, Index: i})
	}
	if err := access.openSource([]byte(source)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(access.Kept, []string{"tagOwners"}) || len(access.Rules[0].Kept) != 0 || !slices.Equal(access.Rules[1].Kept, []string{"sock"}) {
		t.Errorf("not drawn: %q, %q, %q", access.Kept, access.Rules[0].Kept, access.Rules[1].Kept)
	}

	at := &AclPolicyEditAt{Index: 1, Text: access.Rules[1].Text}
	fields, err := aclPolicyFieldsOfText([]byte(at.Text), TeamAccessRuleGrant)
	if err != nil {
		t.Fatal(err)
	}
	fields.Dst = []string{"tag:ci"}
	set := testAclEdit(t, source, &AclPolicyEdit{Act: AclPolicyEditRuleSet, Kind: TeamAccessRuleGrant, At: at, Rule: fields})
	if want := strings.Replace(source, `"dst": ["tag:db"]`, `"dst": ["tag:ci"]`, 1); string(set.Document) != want {
		t.Errorf("changed more than its target:\n%s", set.Document)
	}
	moved := testAclEdit(t, source, &AclPolicyEdit{Act: AclPolicyEditRuleMove, Kind: TeamAccessRuleGrant, At: at, After: &AclPolicyEditAt{Index: -1}})
	if rules := testAclEditRules(t, moved.Document, TeamAccessRuleGrant); len(rules) != 2 || rules[0].text != at.Text || !strings.Contains(string(moved.Document), kept) {
		t.Errorf("moved, the document is\n%s", moved.Document)
	}
}
