//go:build !sidecar_http && !ios_extension

// Edits of a Team's own roles in the policy's own text (acl_policy_edit_roles.go): a new role brings its group and tag, a
// changed one keeps its entry's comments and order, ranges never meet, and what no reader takes is refused with its key.

package sidecar

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

var testAclRoleId, testAclRoleOtherId = testConfigId("the night shift"), testConfigId("the build machines")

// A policy with two roles, as a person writes one.
func testAclRolesPolicy() string {
	return `{
  "groups": { "group:design": ["dana@team.example"], "group:night": ["sam@team.example"] },
  "tagOwners": { "tag:ci": ["autogroup:admin"] },
  // ranges are ours to give
  "roles": [
    // who answers at night
    { "name": "Night shift", /* since May */ "id": "` + testAclRoleId.String() + `", "group": "group:night", "range": "16.0/24" }, // two people
    { "id": "` + testAclRoleOtherId.String() + `", "name": "Build machines", "tag": "tag:ci" },
    { "builtIn": "admin", "range": "24.0/24" },
  ],
  "grants": [ { "src": ["group:night"], "dst": ["tag:ci"], "allow": ["dial"] } ],
}
`
}

func testAclRolesOf(t *testing.T, edited *AclPolicyEdited) []*AclOwnRole {
	t.Helper()
	if edited.Document == nil {
		t.Fatalf("no document: conflicts %v, refusals %+v", edited.Conflicts, edited.Refusals)
	}
	policy, err := ParseAclPolicy(edited.Document)
	if err != nil {
		t.Fatalf("%v:\n%s", err, edited.Document)
	}
	return policy.Roles
}

// A new role makes the group and tag that the document lacks, takes the next free range of its size, and people who are
// added after it are in its group. A document without any block of them gets each.
func TestAclPolicyEditAddsARole(t *testing.T) {
	first, second := testConfigId("first new"), testConfigId("second new")
	edits := []*AclPolicyEdit{
		{Act: AclPolicyEditRoleAdd, Role: &AclOwnRole{Id: first, Name: "Ops \"on call\"", Group: "group:ops", Tag: "tag:ops", Range: "/24"}},
		{Act: AclPolicyEditRoleAdd, Role: &AclOwnRole{Id: second, Name: "Design", Group: "group:design", Range: "/24"}},
		{Act: AclPolicyEditPersonAdd, Group: "group:ops", Email: "ivy@team.example"},
	}
	for name, source := range map[string]string{"with roles": testAclRolesPolicy(), "without": "{\n  \"groups\": { \"group:design\": [] },\n}\n"} {
		edited := testAclEdit(t, source, edits...)
		roles := testAclRolesOf(t, edited)
		if len(roles) < 2 {
			t.Fatalf("%s: %d roles", name, len(roles))
		}
		made := roles[len(roles)-2:]
		if made[0].Id != first || made[0].Name != "Ops \"on call\"" || made[0].Group != "group:ops" || made[0].Tag != "tag:ops" || made[1].Id != second || made[1].Tag != "" {
			t.Errorf("%s: made %+v and %+v", name, made[0], made[1])
		}
		ranges := []string{}
		for _, role := range roles {
			if role.Range != "" {
				ranges = append(ranges, role.Range)
			}
		}
		if sorted := slices.Sorted(slices.Values(ranges)); len(slices.Compact(sorted)) != len(ranges) || !strings.HasSuffix(made[0].Range, "/24") || !strings.HasSuffix(made[1].Range, "/24") {
			t.Errorf("%s: the ranges are %q", name, ranges)
		}
		policy, err := ParseAclPolicy(edited.Document)
		if err != nil {
			t.Fatal(err)
		}
		if i := slices.IndexFunc(policy.Groups, func(group AclGroup) bool { return group.Group.String() == "group:ops" }); i < 0 || len(policy.Groups[i].Members) != 1 {
			t.Errorf("%s: the groups are %+v", name, policy.Groups)
		}
		if len(edited.Changes) != 3 || edited.Changes[0].Role != "Ops \"on call\"" || edited.Changes[0].Before != "" || edited.Changes[0].After == "" {
			t.Errorf("%s: the changes are %+v", name, edited.Changes)
		}
	}
	if document := string(testAclEdit(t, testAclRolesPolicy(), edits...).Document); !strings.Contains(document, "// who answers at night") || !strings.Contains(document, "/* since May */") {
		t.Errorf("a comment is gone:\n%s", document)
	}
}

// A changed role keeps its place, its comments, the order of its keys and its range; as it is, it changes nothing.
func TestAclPolicyEditChangesARole(t *testing.T) {
	source := testAclRolesPolicy()
	as := func(change func(role *AclOwnRole)) *AclPolicyEdit {
		role := &AclOwnRole{Id: testAclRoleId, Name: "Night shift", Group: "group:night", Range: "16.0/24"}
		change(role)
		return &AclPolicyEdit{Act: AclPolicyEditRoleSet, RoleId: &testAclRoleId, Role: role}
	}
	for name, edit := range map[string]*AclPolicyEdit{"as it is": as(func(role *AclOwnRole) {}), "a range of its size": as(func(role *AclOwnRole) { role.Range = "/24" })} {
		if edited := testAclEdit(t, source, edit); string(edited.Document) != source || len(edited.Changes) != 0 {
			t.Errorf("%s: %+v\n%s", name, edited.Changes, edited.Document)
		}
	}
	renamed := testAclEdit(t, source, as(func(role *AclOwnRole) { role.Name = "Late shift" }))
	if want := strings.Replace(source, `"Night shift"`, `"Late shift"`, 1); string(renamed.Document) != want {
		t.Errorf("renamed:\n%s", renamed.Document)
	}
	moved := testAclRolesOf(t, testAclEdit(t, source, as(func(role *AclOwnRole) { role.Range, role.Tag = "/22", "tag:night" })))
	if role := moved[0]; !strings.HasSuffix(role.Range, "/22") || role.Tag != "tag:night" || role.Name != "Night shift" || moved[2].Range != "24.0/24" {
		t.Errorf("moved: %+v", role)
	}
	bare := testAclRolesOf(t, testAclEdit(t, source, as(func(role *AclOwnRole) { role.Range = "" })))
	if bare[0].Range != "" {
		t.Errorf("without a range: %+v", bare[0])
	}
	// the review names the provider's group that a role follows, on the change that binds it and on each after it
	follow := &AclPolicyEdit{Act: AclPolicyEditRoleDirectory, RoleId: &testAclRoleId, Directory: "group:night@team.example"}
	followed := testAclEdit(t, source, follow, &AclPolicyEdit{Act: AclPolicyEditRoleRemove, RoleId: &testAclRoleId})
	if len(followed.Changes) != 2 || followed.Changes[0].FollowsGroup != "night" || followed.Changes[1].FollowsGroup != "night" || renamed.Changes[0].FollowsGroup != "" {
		t.Errorf("a role that follows a group: %+v", followed.Changes)
	}
	gone := testConfigId("a role that nobody made")
	if edited := testAclEdit(t, source, &AclPolicyEdit{Act: AclPolicyEditRoleSet, RoleId: &gone, Role: &AclOwnRole{Name: "a", Group: "group:night"}}); !slices.Equal(edited.Conflicts, []int{0}) {
		t.Errorf("a role that is gone: %+v", edited)
	}
	if edited := testAclEdit(t, source, &AclPolicyEdit{Act: AclPolicyEditRoleAdd, Role: &AclOwnRole{Id: testAclRoleId, Name: "a", Group: "group:design"}}); !slices.Equal(edited.Conflicts, []int{0}) {
		t.Errorf("a role with an id that stands: %+v", edited)
	}
}

// A role that is taken out leaves its group, tag and rules, and its group can then go too. A built-in role has a range
// or no entry.
func TestAclPolicyEditRemovesRolesAndRanges(t *testing.T) {
	source := testAclRolesPolicy()
	remove := &AclPolicyEdit{Act: AclPolicyEditRoleRemove, RoleId: &testAclRoleId}
	edited := testAclEdit(t, source, remove)
	if roles := testAclRolesOf(t, edited); len(roles) != 2 || roles[0].Id != testAclRoleOtherId || !strings.Contains(string(edited.Document), `"group:night": ["sam@team.example"]`) {
		t.Errorf("removed:\n%s", edited.Document)
	}
	if edited = testAclEdit(t, string(edited.Document), remove); len(edited.Changes) != 0 || edited.Document == nil {
		t.Errorf("removed twice: %+v", edited)
	}
	group := &AclPolicyEdit{Act: AclPolicyEditGroupRemove, Group: "group:design"}
	made := &AclPolicyEdit{Act: AclPolicyEditRoleAdd, Role: &AclOwnRole{Id: testConfigId("design"), Name: "Design", Group: "group:design"}}
	if edited = testAclEdit(t, source, made, group); len(edited.Refusals) != 1 || edited.Refusals[0].Edit != 1 || edited.Refusals[0].Reason != AclPolicyRefusedRole {
		t.Errorf("a group that a new role is made of: %+v", edited.Refusals)
	}
	taken := &AclPolicyEdit{Act: AclPolicyEditRoleRemove, RoleId: &made.Role.Id}
	if edited = testAclEdit(t, source, made, taken, group); len(edited.Refusals) != 0 || strings.Contains(string(edited.Document), "group:design") {
		t.Errorf("a group without its role: %+v", edited)
	}

	built := func(name string, addresses string) []*AclOwnRole {
		return testAclRolesOf(t, testAclEdit(t, source, &AclPolicyEdit{Act: AclPolicyEditRoleRange, BuiltIn: name, Range: addresses}))
	}
	if roles := built("admin", ""); len(roles) != 2 {
		t.Errorf("without its range the admins' entry stands: %+v", roles[len(roles)-1])
	}
	if roles := built("admin", "32.0/22"); len(roles) != 3 || roles[2].Range != "32.0/22" {
		t.Errorf("the admins' range is %+v", roles[len(roles)-1])
	}
	if roles := built("member", "/20"); len(roles) != 4 || roles[3].BuiltIn != "member" || !strings.HasSuffix(roles[3].Range, "/20") {
		t.Errorf("the members' range is %+v", roles[len(roles)-1])
	}
}

// A policy that says something this release doesn't know is changed by no edit, of a role or of anything else: a change
// that was worked out without it could undo what a later release wrote.
func TestAclPolicyEditChangesNoPolicyOfALaterRelease(t *testing.T) {
	source := testAclRolesPolicy()
	edits := map[string]*AclPolicyEdit{
		"add a role": {Act: AclPolicyEditRoleAdd, Role: &AclOwnRole{Id: testConfigId("a new role"), Name: "Ops", Group: "group:ops"}},
		"change a role": {Act: AclPolicyEditRoleSet, RoleId: &testAclRoleId,
			Role: &AclOwnRole{Id: testAclRoleId, Name: "Nights", Group: "group:night", Range: "16.0/24"}},
		"remove a role":   {Act: AclPolicyEditRoleRemove, RoleId: &testAclRoleOtherId},
		"change a range":  {Act: AclPolicyEditRoleRange, BuiltIn: "admin", Range: "32.0/22"},
		"add a person":    {Act: AclPolicyEditPersonAdd, Group: "group:night", Email: "ivy@team.example"},
		"remove a person": {Act: AclPolicyEditPersonRemove, Group: "group:night", Email: "sam@team.example"},
	}
	for name, later := range map[string][2]string{
		"a block":              {`"tagOwners":`, `"laterBlock": {}, "tagOwners":`},
		"a word of a role":     {`"group": "group:night",`, `"group": "group:night", "laterWord": 1,`},
		"a built-in role":      {`"builtIn": "admin"`, `"builtIn": "later"`},
		"a way to use a thing": {`"allow": ["dial"]`, `"allow": ["dial", "later"]`},
	} {
		if strings.Count(source, later[0]) != 1 {
			t.Fatalf("%s: the policy has no single %s", name, later[0])
		}
		document := strings.Replace(source, later[0], later[1], 1)
		for act, edit := range edits {
			if edited, err := ApplyAclPolicyEdits([]byte(document), []*AclPolicyEdit{edit}); edited != nil || !errors.Is(err, ErrAclPolicyUnknownWord) {
				t.Errorf("%s of a later release, %s: %+v, %v", name, act, edited, err)
			}
		}
	}
	// each of them changes the policy without that word
	for act, edit := range edits {
		if edited := testAclEdit(t, source, edit); edited.Document == nil || string(edited.Document) == source {
			t.Errorf("%s changes nothing: %+v", act, edited.Refusals)
		}
	}
}

// What no reader takes is refused with the key that it stands in, and nothing is written.
func TestAclPolicyEditRefusesRoles(t *testing.T) {
	id := testConfigId("a new role")
	add := func(role AclOwnRole) *AclPolicyEdit {
		if role.Id == (Id{}) {
			role.Id = id
		}
		return &AclPolicyEdit{Act: AclPolicyEditRoleAdd, Role: &role}
	}
	for name, each := range map[string]struct {
		edit   *AclPolicyEdit
		field  string
		reason string
	}{
		"no role":              {edit: &AclPolicyEdit{Act: AclPolicyEditRoleAdd}, reason: AclPolicyRefusedEmpty},
		"no id":                {edit: &AclPolicyEdit{Act: AclPolicyEditRoleAdd, Role: &AclOwnRole{Name: "a", Group: "group:a"}}, reason: AclPolicyRefusedEmpty},
		"a name twice":         {edit: add(AclOwnRole{Name: "Night shift", Group: "group:a"}), field: "name", reason: AclPolicyRefusedName},
		"a name that turns":    {edit: add(AclOwnRole{Name: "ops\u202egnp", Group: "group:a"}), field: "name", reason: AclPolicyRefusedName},
		"a name of a space":    {edit: add(AclOwnRole{Name: " ", Group: "group:a"}), field: "name", reason: AclPolicyRefusedName},
		"nobody and nothing":   {edit: add(AclOwnRole{Name: "a"}), reason: AclPolicyRefusedRule},
		"another role's group": {edit: add(AclOwnRole{Name: "a", Group: "group:night"}), reason: AclPolicyRefusedRule},
		"ranges that meet":     {edit: add(AclOwnRole{Name: "a", Group: "group:a", Range: "16.0/22"}), field: "range", reason: AclPolicyRefusedText},
		"the services' range":  {edit: add(AclOwnRole{Name: "a", Group: "group:a", Range: "0.0/24"}), field: "range", reason: AclPolicyRefusedText},
		"no size":              {edit: add(AclOwnRole{Name: "a", Group: "group:a", Range: "/x"}), field: "range", reason: AclPolicyRefusedText},
		"a size too large":     {edit: add(AclOwnRole{Name: "a", Group: "group:a", Range: "/8"}), field: "range", reason: AclPolicyRefusedLimit},
		"no such built-in":     {edit: &AclPolicyEdit{Act: AclPolicyEditRoleRange, BuiltIn: "boss", Range: "/24"}, field: "built_in", reason: AclPolicyRefusedText},
	} {
		edited := testAclEdit(t, testAclRolesPolicy(), each.edit)
		if edited.Document != nil || len(edited.Refusals) != 1 || edited.Refusals[0].Edit != 0 || edited.Refusals[0].Field != each.field || edited.Refusals[0].Reason != each.reason {
			t.Errorf("%s: %+v", name, edited.Refusals)
		}
	}
}

// A role that the log gives rights isn't taken out; one whose row is empty by now is.
func TestAclPolicyEditKeepsARoleWithRights(t *testing.T) {
	state := &ConfigState{roleRights: map[Id]*bridge.RoleRightsRow{
		testAclRoleId:      {RoleId: testAclRoleId.Bytes(), Rights: uint32(MemberRightRead), MemberIds: [][]byte{testConfigId("sam").Bytes()}},
		testAclRoleOtherId: {RoleId: testAclRoleOtherId.Bytes()},
	}}
	edits := []*AclPolicyEdit{{Act: AclPolicyEditRoleRemove, RoleId: &testAclRoleOtherId}, {Act: AclPolicyEditRoleRemove, RoleId: &testAclRoleId}}
	if refusals := aclPolicyEditRoleRights(state, edits); len(refusals) != 1 || refusals[0].Edit != 1 || refusals[0].Reason != AclPolicyRefusedRoleRights {
		t.Errorf("refused %+v", refusals)
	}
}
