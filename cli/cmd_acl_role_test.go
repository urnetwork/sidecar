// ur acl role and its rights: each sends the edit or the statement that its words mean and signs only after a yes, and a
// person who gains a right is named by the server's member list. Synthetic values only.

package cli

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A daemon's answers for the rights of the world's one own role, "Design", and what it was sent.
type testUrAclRightsStand struct {
	role  sidecar.Id
	plan  *sidecar.SidecarRightsPlan
	err   error
	reply *sidecar.DaemonTeamRoleReply

	planned []*sidecar.DaemonTeamRightsParams
	signed  []*sidecar.DaemonTeamRightsParams
}

func (self *testUrAclRightsStand) methods(stand *testUrAclEditStand) []*sidecar.DaemonMethod {
	read := func(call *sidecar.DaemonCall) (*sidecar.DaemonTeamRightsParams, error) {
		params := &sidecar.DaemonTeamRightsParams{}
		return params, decodeUrParams(call, params)
	}
	return []*sidecar.DaemonMethod{
		stand.method(sidecar.DaemonMethodTeamRightsPlan, false, func(call *sidecar.DaemonCall) (any, error) {
			params, err := read(call)
			if err != nil || self.err != nil {
				return nil, errors.Join(err, self.err)
			}
			self.planned = append(self.planned, params)
			return self.plan, nil
		}),
		stand.method(sidecar.DaemonMethodTeamRightsChange, true, func(call *sidecar.DaemonCall) (any, error) {
			params, err := read(call)
			self.signed = append(self.signed, params)
			return self.reply, err
		}),
	}
}

func newTestUrAclRoleWorld(t *testing.T) (*testUrAclWorld, *testUrAclRightsStand) {
	t.Helper()
	rights := &testUrAclRightsStand{role: sidecar.NewId(), reply: &sidecar.DaemonTeamRoleReply{Position: 7}}
	world := newTestUrAclWorld(t, rights.methods)
	access := world.stand.access
	access.OwnRolesOn, access.MayGiveRights = true, []string{"read", "policy", "devices", "people", "keys"}
	access.Roles = append([]*sidecar.TeamAccessRole{{Key: "role:" + rights.role.String(), Kind: sidecar.TeamAccessRoleOwn, Name: "Design", RoleId: &rights.role,
		Group: "group:design", DirectoryGroup: "group:design@team.example",
		People: []*sidecar.TeamAccessPerson{{MemberId: &world.ana, Email: "ana@team.example", Member: true, InForce: true}}}}, access.Roles...)
	return world, rights
}

func TestUrAclRoleUsageForms(t *testing.T) {
	testUrAclForms(t, [][]string{
		{"role"}, {"role", "list"}, {"role", "show", "Design"}, {"role", "add", "Design", "--range=22"}, {"role", "rename", "Design", "Drawing"},
		{"role", "range", "Design", "none"}, {"role", "remove", "Design"}, {"role", "rights", "Design", "--right=read", "--right=devices", "--member=a@team.example"},
	})
}

// Each command of a role sends its edit; a name that people could take for another role's is refused, and one of two that
// look alike is named by its id alone.
func TestUrAclRoleEdits(t *testing.T) {
	world, rights := newTestUrAclRoleWorld(t)
	for _, test := range []struct {
		words []string
		check func(edit *sidecar.AclPolicyEdit) bool
	}{
		{words: []string{"role", "add", "Build Machines"}, check: func(edit *sidecar.AclPolicyEdit) bool {
			return edit.Act == sidecar.AclPolicyEditRoleAdd && edit.Role.Id != sidecar.Id{} && *edit.Role == sidecar.AclOwnRole{Id: edit.Role.Id, Name: "Build Machines", Group: "group:build-machines"}
		}},
		{words: []string{"role", "add", "CI", "--tag=ci", "--range=22"}, check: func(edit *sidecar.AclPolicyEdit) bool {
			return edit.Act == sidecar.AclPolicyEditRoleAdd && *edit.Role == sidecar.AclOwnRole{Id: edit.Role.Id, Name: "CI", Tag: "tag:ci", Range: "/22"}
		}},
		{words: []string{"role", "rename", "design", "Drawing"}, check: func(edit *sidecar.AclPolicyEdit) bool {
			return edit.Act == sidecar.AclPolicyEditRoleSet && *edit.RoleId == rights.role &&
				*edit.Role == sidecar.AclOwnRole{Id: rights.role, Name: "Drawing", Group: "group:design", Directory: "group:design@team.example"}
		}},
		{words: []string{"role", "range", "network admin", "16.0/24"}, check: func(edit *sidecar.AclPolicyEdit) bool {
			return edit.Act == sidecar.AclPolicyEditRoleRange && edit.RoleId == nil && edit.BuiltIn == "network_admin" && edit.Range == "16.0/24"
		}},
		{words: []string{"role", "range", rights.role.String(), "none"}, check: func(edit *sidecar.AclPolicyEdit) bool {
			return edit.Act == sidecar.AclPolicyEditRoleSet && *edit.RoleId == rights.role && edit.Role.Id == rights.role && edit.Role.Name != "" && edit.Role.Range == ""
		}},
		{words: []string{"role", "remove", "Design"}, check: func(edit *sidecar.AclPolicyEdit) bool {
			return edit.Act == sidecar.AclPolicyEditRoleRemove && *edit.RoleId == rights.role
		}},
	} {
		world.stand.planned = nil
		if code := world.run([]string{"n"}, test.words...); code != urExitOk || len(world.stand.planned) != 1 {
			t.Errorf("%v: exit %d, %d plans, %s", test.words, code, len(world.stand.planned), world.errs)
		} else if edit := world.stand.planned[0].Editing.Edits[0]; !test.check(edit) {
			t.Errorf("%v: it planned %+v, %+v", test.words, edit, edit.Role)
		}
	}
	world.stand.planned = nil
	other := sidecar.NewId()
	world.stand.access.Roles = append(world.stand.access.Roles, &sidecar.TeamAccessRole{Kind: sidecar.TeamAccessRoleOwn, Name: "De sign", RoleId: &other, Group: "group:other"})
	for _, test := range []struct {
		words []string
		want  string
	}{
		{words: []string{"role", "add", "Network-Admin"}, want: "called that already"},
		{words: []string{"role", "add", "???"}, want: "--group="},
		{words: []string{"role", "add", "Other", "--group=design"}, want: "made of this group"},
		{words: []string{"role", "remove", "design"}, want: "by its id"},
		{words: []string{"role", "remove", "admin"}, want: "built-in role"},
		{words: []string{"role", "rename", "admin", "Boss"}, want: "built-in role"},
		{words: []string{"role", "range", other.String(), "40"}, want: "a size from 18 to 28"},
	} {
		if code := world.run([]string{"y"}, test.words...); code != urExitFailed || len(world.stand.planned) != 0 || !strings.Contains(world.errs.String(), test.want) {
			t.Errorf("%v: exit %d, %d plans, %s", test.words, code, len(world.stand.planned), world.errs)
		}
	}
	if code := world.run([]string{"n"}, "role", "remove", other.String()); code != urExitOk || len(world.stand.planned) != 1 || *world.stand.planned[0].Editing.Edits[0].RoleId != other {
		t.Errorf("by its id: exit %d, %s", code, world.errs)
	}
}

// The roles and one of them are read with nothing planned, and a name that somebody wrote with a terminal's own signs
// comes out without them.
func TestUrAclRoleShowsWithoutChanging(t *testing.T) {
	world, rights := newTestUrAclRoleWorld(t)
	world.stand.access.Roles[0].Name = "Design\x1b[2J\u202e"
	world.stand.access.RoleRights = []*sidecar.TeamAccessRoleRights{{RoleId: rights.role, Rights: []string{"read", "devices"}, MemberIds: []sidecar.Id{world.kim}}}
	for _, words := range [][]string{{"role"}, {"role", "list"}, {"role", "show", rights.role.String()}, {"role", "rights", rights.role.String()}} {
		if code := world.run(nil, words...); code != urExitOk || !strings.Contains(world.out.String(), rights.role.String()) || strings.ContainsAny(world.out.String(), "\x1b\u202e") {
			t.Errorf("%v: exit %d, %q%s", words, code, world.out.String(), world.errs)
		}
	}
	for _, want := range []string{"let devices in and remove them (devices)", "ana@team.example  (has the access, not the rights)", "kim@team.example by the access rules, member " + world.kim.String() + "  (no longer in the role, and still has its rights)"} {
		if !strings.Contains(world.out.String(), want) {
			t.Errorf("the role doesn't say %q:\n%s", want, world.out)
		}
	}
	if len(world.stand.planned)+len(rights.planned) != 0 {
		t.Error("a read planned something")
	}
}

// Rights go to a person by the address that the server's member list has, "read" comes with every other right, the
// question names the person whole, and what is signed is what was planned.
func TestUrAclRightsNameThePersonByTheMemberList(t *testing.T) {
	world, rights := newTestUrAclRoleWorld(t)
	reads := world.directory(t, map[string]sidecar.Id{"ana@team.example": world.ana, "kim@team.example": world.kim})
	rights.plan = &sidecar.SidecarRightsPlan{RoleId: rights.role, After: []string{"read", "devices"}, Needed: 2, Digest: "d2",
		People: []*sidecar.TeamAccessRightsChange{{MemberId: world.kim, Gains: []string{"read", "devices"}}}}
	rights.reply = &sidecar.DaemonTeamRoleReply{ProposalId: "abcd"}
	words := []string{"role", "rights", "Design", "--right=devices", "--member=Kim@team.example"}
	if code := world.run([]string{"n"}, words...); code != urExitOk || *reads != 1 || len(rights.planned) != 1 || len(rights.signed) != 0 {
		t.Fatalf("a no: exit %d, %d reads, %d plans, %d signed, %s", code, *reads, len(rights.planned), len(rights.signed), world.errs)
	}
	for _, want := range []string{"kim@team.example, member " + world.kim.String() + ": Member\n", "devices: kims-laptop", "gains: read, devices", "2 admins must sign"} {
		if !strings.Contains(world.out.String(), want) {
			t.Errorf("the question doesn't say %q:\n%s", want, world.out)
		}
	}
	if code := world.run([]string{"y"}, words...); code != urExitOk || len(rights.signed) != 1 || !strings.Contains(world.out.String(), "It waits as abcd") {
		t.Fatalf("a yes: exit %d, %d signed, %s%s", code, len(rights.signed), world.out, world.errs)
	}
	signed := rights.signed[0]
	if signed.Digest != "d2" || signed.RoleId != rights.role || !slices.Equal(signed.Rights, []string{"read", "devices"}) || !slices.Equal(signed.MemberIds, []sidecar.Id{world.kim}) ||
		!maps.Equal(signed.Addresses, map[sidecar.Id]string{world.kim: "kim@team.example"}) {
		t.Errorf("it signed %+v", signed)
	}

	// by the member_id the address is read all the same, and somebody whom the list doesn't hold gets nothing
	if code := world.run([]string{"n"}, "role", "rights", "Design", "--right=devices", "--member="+world.kim.String()); code != urExitOk || *reads != 3 ||
		rights.planned[2].Addresses[world.kim] != "kim@team.example" {
		t.Errorf("by id: exit %d, %d reads, %s", code, *reads, world.errs)
	}
	plans := len(rights.planned)
	for _, member := range []string{"nobody@team.example", sidecar.NewId().String(), "kim"} {
		if code := world.run([]string{"y"}, "role", "rights", "Design", "--right=devices", "--member="+member); code != urExitFailed || len(rights.planned) != plans {
			t.Errorf("%s: exit %d, %d plans more", member, code, len(rights.planned)-plans)
		}
	}
}

// Somebody who gains a right and has no address in the member list is never shown by the name that the rules have.
func TestUrAclRightsNeverTakeANameFromTheRules(t *testing.T) {
	world, rights := newTestUrAclRoleWorld(t)
	world.directory(t, map[string]sidecar.Id{"": world.kim})
	rights.plan = &sidecar.SidecarRightsPlan{RoleId: rights.role, After: []string{"read"}, Needed: 1, Digest: "d4",
		People: []*sidecar.TeamAccessRightsChange{{MemberId: world.kim, Gains: []string{"read"}}}}
	code := world.run([]string{"n"}, "role", "rights", "Design", "--right=read", "--member="+world.kim.String())
	if text := world.out.String(); code != urExitOk || strings.Contains(text, "kim@team.example") || !strings.Contains(text, "somebody with no address in the member list, member "+world.kim.String()+": Member\n") {
		t.Errorf("exit %d, it shows\n%s%s", code, text, world.errs)
	}
}

// Rights are taken from somebody who is gone from the member list too, whom the question then names by member id alone,
// and the core's refusals come out in words.
func TestUrAclRightsAreTakenFromSomebodyWhoIsGone(t *testing.T) {
	world, rights := newTestUrAclRoleWorld(t)
	reads := world.directory(t, nil)
	world.stand.access.RoleRights = []*sidecar.TeamAccessRoleRights{{RoleId: rights.role, Rights: []string{"read", "policy", "devices"}, MemberIds: []sidecar.Id{world.ana, world.kim}}}
	rights.plan = &sidecar.SidecarRightsPlan{RoleId: rights.role, Before: []string{"read", "policy", "devices"}, Needed: 1, Digest: "d3",
		People: []*sidecar.TeamAccessRightsChange{{MemberId: world.kim, Loses: []string{"policy"}}}}
	for _, test := range []struct {
		words   []string
		rights  []string
		members int
	}{
		{words: []string{"--none"}},
		{words: []string{"--right=devices"}, rights: []string{"read", "devices"}, members: 2},
		{words: []string{"--member=" + world.kim.String()}, rights: []string{"read", "policy", "devices"}, members: 1},
	} {
		rights.signed = nil
		if code := world.run([]string{"y"}, append([]string{"role", "rights", "Design"}, test.words...)...); code != urExitOk || len(rights.signed) != 1 {
			t.Errorf("%v: exit %d, %s", test.words, code, world.errs)
			continue
		}
		if signed := rights.signed[0]; !slices.Equal(signed.Rights, test.rights) || len(signed.MemberIds) != test.members || signed.Digest != "d3" || len(signed.Addresses) != 0 ||
			!strings.Contains(world.out.String(), "somebody who isn't in the member list, member "+world.kim.String()) {
			t.Errorf("%v: it signed %+v", test.words, signed)
		}
	}
	if *reads != 3 {
		t.Errorf("the member list was read %d times", *reads)
	}
	for _, words := range [][]string{{"--none", "--right=read"}, {"--right=none"}, {"--right=everything"}} {
		if code := world.run([]string{"y"}, append([]string{"role", "rights", "Design"}, words...)...); code != urExitFailed {
			t.Errorf("%v: exit %d", words, code)
		}
	}
	for refusal, want := range map[error]string{
		sidecar.ErrSidecarRightsOff: "--feature=team_roles", sidecar.ErrSidecarAddressDiffers: "name different people", sidecar.ErrSidecarRightsNotHeld: "only an Owner gives billing",
	} {
		rights.err = refusal
		if code := world.run([]string{"y"}, "role", "rights", "Design", "--none"); code != urExitFailed || !strings.Contains(world.errs.String(), want) {
			t.Errorf("%v: exit %d, %s", refusal, code, world.errs)
		}
	}
}

// What the core refuses about a role never comes out in the words for a rule.
func TestUrAclRoleRefusalsSpeakOfTheRole(t *testing.T) {
	edits := []*sidecar.AclPolicyEdit{{Act: sidecar.AclPolicyEditRoleAdd, Role: &sidecar.AclOwnRole{Name: "Design"}}}
	for want, refusal := range map[string]*sidecar.AclPolicyEditRefusal{
		"--range /22: no range of this size is free":                                                                  {Field: "range", Value: "/22", Reason: sidecar.AclPolicyRefusedLimit, Text: "no range of this size is free"},
		"--range 16.1/22: a role can't have this":                                                                     {Field: "range", Value: "16.1/22", Reason: sidecar.AclPolicyRefusedText},
		"the name Design: no role can have this name, or another one has it. Choose another name":                     {Field: "name", Value: "Design", Reason: sidecar.AclPolicyRefusedName},
		"this team hasn't turned on roles of its own. An Owner or Admin does: ur admin settings --feature=team_roles": {Reason: sidecar.AclPolicyRefusedFeature},
		"this role still gives rights. Take them first: ur acl role rights <role> --none":                             {Reason: sidecar.AclPolicyRefusedRoleRights},
	} {
		if text := urAclRefusalLine(edits, refusal); text != want {
			t.Errorf("%s of %s: %q", refusal.Reason, refusal.Field, text)
		}
	}
}
