//go:build !ios_extension && !sidecar_http

// A Team's own role in the policy document (§8.5; owner decisions 909, 911). Synthetic values only.

package sidecar

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
)

// The document's part of a role: its group, its tag's row and one grant for each thing it reaches are written beside
// what a person wrote, which stays byte for byte; a change touches only what it changes; and taking the role away
// leaves the document saying what it said before, or is refused while another rule names it.
func TestTeamRoleInThePolicyDocument(t *testing.T) {
	source := `{
  // what a person wrote stays
  "groups": { "group:ops": ["dana@acme.example"], },
  "grants": [
    { "src": ["group:ops"], "dst": ["tag:build"], "allow": ["dial"] }, // ops reach the builders
  ],
  "tagOwners": { "tag:build": ["group:ops"] },
}
`
	role := testTeamRole("contractors", 0x2000, 24)
	ssh := &AclTeamRoleReach{To: []string{"tag:build"}, Ports: []string{"tcp:22"}}
	web := &AclTeamRoleReach{To: []string{"group:ops", "tag:build"}, Ports: []string{"tcp:443"}, Allow: []string{"dial"}}
	set := func(source string, people []string, reach ...*AclTeamRoleReach) string {
		edited, err := SetAclTeamRole([]byte(source), role, people, reach)
		if err != nil {
			t.Fatal(err)
		}
		held, err := AclTeamRoleOf(edited, role)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(held.People, people) || len(held.Reach) != len(reach) || held.Further {
			t.Fatalf("the document says %v and %d, want %v and %d", held.People, len(held.Reach), people, len(reach))
		}
		for i, one := range reach {
			if !slices.ContainsFunc(held.Reach, one.equal) {
				t.Fatalf("access %d is not held", i)
			}
		}
		for _, kept := range []string{"// what a person wrote stays", `{ "src": ["group:ops"], "dst": ["tag:build"], "allow": ["dial"] }`, "// ops reach the builders", `"group:ops": ["dana@acme.example"]`} {
			if !strings.Contains(string(edited), kept) {
				t.Fatalf("%q is gone from\n%s", kept, edited)
			}
		}
		return string(edited)
	}
	first := set(source, []string{"cleo@acme.example", "dana@acme.example"}, ssh)
	policy, err := ParseAclPolicy([]byte(first))
	if err != nil {
		t.Fatal(err)
	}
	if len(policy.Groups) != 2 || len(policy.TagOwners) != 2 || len(policy.Grants) != 2 {
		t.Fatalf("the document holds %d groups, %d tags and %d grants", len(policy.Groups), len(policy.TagOwners), len(policy.Grants))
	}
	second := set(first, []string{"dana@acme.example", "eli@acme.example"}, ssh, web)
	third := set(second, []string{"eli@acme.example"}, web)
	if again := set(third, []string{"eli@acme.example"}, web); again != third {
		t.Fatalf("the same role again changes the document:\n%s", again)
	}
	set(third, []string{})
	removed, err := RemoveAclTeamRole([]byte(third), role)
	if err != nil {
		t.Fatal(err)
	}
	if string(removed) != source {
		t.Fatalf("taking the role away leaves\n%s", removed)
	}

	named := strings.Replace(third, `"src": ["group:ops"], "dst"`, `"src": ["group:ops", "group:contractors"], "dst"`, 1)
	if _, err := RemoveAclTeamRole([]byte(named), role); !errors.Is(err, ErrAclTeamRoleNamed) {
		t.Fatalf("a role another rule names: %v", err)
	}
	// a grant of the role's own with an end is a person's: a change keeps it, the role's end takes it
	ending := strings.Replace(third, `"grants": [`, `"grants": [ { "src": ["tag:contractors", "group:contractors"], "dst": ["tag:build"], "allow": ["dial"], "expires": "2031-01-02T00:00:00Z" },`, 1)
	kept, err := SetAclTeamRole([]byte(ending), role, []string{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if held, err := AclTeamRoleOf(kept, role); err != nil || !held.Further || len(held.Reach) != 0 {
		t.Fatalf("a grant with an end: %+v, %v", held, err)
	}
	if removed, err = RemoveAclTeamRole(kept, role); err != nil || bytes.Contains(removed, []byte("contractors")) {
		t.Fatalf("the role's end leaves %s, %v", removed, err)
	}
	for _, bad := range []*AclTeamRoleReach{{}, {To: []string{"nobody"}}, {To: []string{"tag:build"}, Ports: []string{"tcp:0"}}, {To: []string{"tag:build"}, Allow: []string{"fly"}}} {
		if _, err := SetAclTeamRole([]byte(source), role, nil, []*AclTeamRoleReach{bad}); !errors.Is(err, ErrAclTeamRoleInvalid) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	if _, err := SetAclTeamRole([]byte(source), role, []string{"nobody"}, nil); !errors.Is(err, ErrAclTeamRoleInvalid) {
		t.Errorf("no email: %v", err)
	}
}
