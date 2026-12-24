//go:build !sidecar_http && !ios_extension

// The switch for people's own Bot sessions as an edit of the document (acl_attach_switch.go).

package sidecar

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

const testAclAttachRest = `{
  // who reaches what
  "groups": { "group:eng": ["dana@team.example"] },
  "grants": [
    { "src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"] }, // own devices
    %s
    { "src": ["group:eng"], "dst": ["autogroup:self"], "allow": ["dial"], "ip": ["tcp:22"] },
  ],
  "requests": [
    { "src": ["autogroup:member"], "dst": ["autogroup:member"], "allow": ["dial"], "approver": ["autogroup:dst-owner"] },
  ],
}`

func testAclAttachSource(grants string) string {
	return strings.Replace(testAclAttachRest, "%s", grants, 1)
}

// The state is read from the attach grants alone.
func TestAclAttachStateReadsTheGrants(t *testing.T) {
	everyone := `{ "src": ["group:eng", "autogroup:member"], "dst": ["autogroup:self"], "allow": ["attach"] },`
	narrow := `{ "src": ["group:eng"], "dst": ["autogroup:self"], "allow": ["attach"] },`
	for _, c := range []struct {
		grants   string
		enclaves bool
		want     string
	}{
		{grants: "", enclaves: true, want: AclAttachOff},
		{grants: narrow, enclaves: true, want: AclAttachSome},
		{grants: everyone, enclaves: true, want: AclAttachOn},
		{grants: narrow + everyone, enclaves: true, want: AclAttachOn},
		{grants: everyone, enclaves: false, want: AclAttachEnclavesOff},
	} {
		policy, err := ParseAclPolicy([]byte(testAclAttachSource(c.grants)))
		if err != nil {
			t.Fatal(err)
		}
		if state := aclAttachState(policy, c.enclaves); state != c.want {
			t.Errorf("%s with enclaves %t stands at %s, not %s", c.grants, c.enclaves, state, c.want)
		}
	}
	if state := aclAttachState(nil, true); state != AclAttachOn {
		t.Errorf("a network with no policy stands at %s", state)
	}
}

// Turned off, the document loses every attach grant and nothing else, a byte of a neighbour included. Turned on again, it
// lets everyone and keeps every other rule. A switch that stands so already changes nothing.
func TestAclAttachDocumentChangesThatRuleAlone(t *testing.T) {
	narrow := `{ "src": ["group:eng"], "dst": ["autogroup:self"], "allow": ["attach"] }`
	off := testAclAttachSource("")
	source := testAclAttachSource(aclAttachGrant + ", // a team's own words\n    " + narrow + ",")
	document, change, err := aclAttachDocument([]byte(source), false)
	if err != nil {
		t.Fatal(err)
	}
	if change.From != AclAttachOn || change.To != AclAttachOff || len(change.Added) != 0 || len(change.Removed) != 2 ||
		change.Removed[0] != aclAttachGrant || change.Removed[1] != narrow {
		t.Errorf("turned off: %+v", change)
	}
	if lines := func(text string) string { return strings.Join(strings.Fields(text), " ") }; lines(string(document)) != lines(off) {
		t.Errorf("turned off:\n%s\nnot\n%s", document, off)
	}

	again, change, err := aclAttachDocument(document, true)
	if err != nil {
		t.Fatal(err)
	}
	if change.From != AclAttachOff || change.To != AclAttachOn || len(change.Removed) != 0 || len(change.Added) != 1 || change.Added[0] != aclAttachGrant {
		t.Errorf("turned on: %+v", change)
	}
	if strings.Count(string(again), aclAttachGrant) != 1 || strings.Replace(string(again), ", "+aclAttachGrant, "", 1) != string(document) {
		t.Errorf("turned on:\n%s", again)
	}

	// narrower rules stay beside the one for everyone
	some := testAclAttachSource(narrow + ",")
	if document, change, err = aclAttachDocument([]byte(some), true); err != nil || change.From != AclAttachSome || !bytes.Contains(document, []byte(narrow)) {
		t.Errorf("from some to on: %+v, %v\n%s", change, err, document)
	}

	for text, on := range map[string]bool{off: false, source: true} {
		if document, change, err = aclAttachDocument([]byte(text), on); err != nil || change.From != change.To || string(document) != text {
			t.Errorf("a switch that stands so already: %+v, %v", change, err)
		}
	}
}

// The starting document's switch turns off and on, and a document with no grants takes one.
func TestAclAttachDocumentOfATeamsStart(t *testing.T) {
	start := AclTeamStartDocumentFor(AuthFeatureEnclaves | AuthFeatureListeners)
	off, _, err := aclAttachDocument(start, false)
	if err != nil {
		t.Fatal(err)
	}
	on, _, err := aclAttachDocument(off, true)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := ParseAclPolicy(on)
	if err != nil || aclAttachState(policy, true) != AclAttachOn {
		t.Errorf("the start's switch, off and on: %v", err)
	}
	for _, source := range []string{`{}`, `{ "grants": [] }`, `{ "groups": {}, }`} {
		document, _, err := aclAttachDocument([]byte(source), true)
		if err != nil {
			t.Errorf("%s: %v", source, err)
			continue
		}
		if policy, err := ParseAclPolicy(document); err != nil || aclAttachState(policy, true) != AclAttachOn {
			t.Errorf("%s: %s, %v", source, document, err)
		}
	}
	for _, source := range []string{``, `[]`, `{ "grants": 1 }`} {
		if _, _, err := aclAttachDocument([]byte(source), true); !errors.Is(err, ErrAclAttachDocument) {
			t.Errorf("%s: %v", source, err)
		}
	}
}
