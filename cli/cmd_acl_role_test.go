// ur acl role and its rights: each sends the edit or the statement that its words mean and signs only after a yes, and a
// person who gains a right is named by the server's member list. Synthetic values only.

package cli

import (
	"errors"
	"maps"
	"reflect"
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

// A role is made, changed and taken away only after a yes on a terminal, and what is saved is the very edit that was
// shown, by its plan's digest. What stops a save stops it before the question, and a change that can't be read goes
// nowhere.
func TestUrAclRoleSavesOnlyWhatWasShownAfterAYes(t *testing.T) {
	world, _ := newTestUrAclRoleWorld(t)
	member := sidecar.NewId()
	whole := world.stand.plans[0]
	whole.People = []*sidecar.AclPolicyEditPerson{{Email: "cleo@team.example", MemberId: member, Role: "auditor", DeviceIds: []sidecar.Id{sidecar.NewId()}}}
	add := []string{"role", "add", "Contractors", "--group=ops", "--range=24"}
	for _, words := range [][]string{add, {"role", "range", "Design", "24"}, {"role", "rename", "Design", "Drawing"}, {"role", "remove", "Design"}} {
		world.stand.planned, world.stand.saved = nil, nil
		if code := world.run(nil, words...); code != urExitFailed || len(world.stand.planned)+len(world.stand.saved) != 0 || !strings.Contains(world.errs.String(), "terminal") {
			t.Errorf("%v with no terminal: exit %d, %d plans, %d saves, %s", words, code, len(world.stand.planned), len(world.stand.saved), world.errs)
		}
		if code := world.run([]string{"no"}, words...); code != urExitOk || len(world.stand.planned) != 1 || len(world.stand.saved) != 0 || !strings.Contains(world.out.String(), "nothing changed") {
			t.Errorf("%v on a no: exit %d, %d plans, %d saves, %s", words, code, len(world.stand.planned), len(world.stand.saved), world.out)
		}
		if code := world.run([]string{"yes"}, words...); code != urExitOk || len(world.stand.planned) != 2 || len(world.stand.saved) != 1 {
			t.Fatalf("%v on a yes: exit %d, %d plans, %d saves, %s", words, code, len(world.stand.planned), len(world.stand.saved), world.errs)
		}
		planned, saved := world.stand.planned[1], world.stand.saved[0]
		if planned.Digest != "" || saved.Digest != "d1" || !reflect.DeepEqual(planned.Editing, saved.Editing) || len(saved.Editing.Edits) != 1 {
			t.Errorf("%v: it planned %+v and saved %+v", words, planned.Editing.Edits[0], saved.Editing.Edits[0])
		}
		// the member whom the server's list has behind a new address
		if text := world.out.String(); !strings.Contains(text, "cleo@team.example is member "+member.String()+", Auditor") || !strings.Contains(text, "In force from the base at 42") {
			t.Errorf("%v shows\n%s", words, text)
		}
	}

	world.stand.planned, world.stand.saved = nil, nil
	for want, plan := range map[string]*sidecar.AclPolicyEditPlan{
		"a test of the policy fails": {Digest: "d1", Failed: []*sidecar.AclPolicyEditFailedCheck{{List: "accept", Src: "ana@team.example", Check: "tag:build#dial"}}},
		"can't save it":              {Digest: "d1", PreviewOnly: true},
		"no complete plan":           {},
		"changed meanwhile":          {Digest: "d1", Conflicts: []int{0}},
		"don't take this change":     {Refusals: []*sidecar.AclPolicyEditRefusal{{Field: "range", Value: "/24", Reason: sidecar.AclPolicyRefusedLimit}}},
	} {
		world.stand.plans = []*sidecar.AclPolicyEditPlan{plan}
		if code := world.run([]string{"yes"}, add...); code != urExitFailed || world.asked != "" || len(world.stand.saved) != 0 || !strings.Contains(world.errs.String(), want) {
			t.Errorf("%s: exit %d, asked %q, %d saves, %s", want, code, world.asked, len(world.stand.saved), world.errs)
		}
	}
	world.stand.planned = nil
	for _, words := range [][]string{{"role", "add", "Contractors", "--range=30"}, {"role", "range", "Design", "wide"}, {"role", "remove", "Nobody"}} {
		if code := world.run([]string{"yes"}, words...); code != urExitFailed || len(world.stand.planned)+len(world.stand.saved) != 0 {
			t.Errorf("%v: exit %d, %d plans, %d saves", words, code, len(world.stand.planned), len(world.stand.saved))
		}
	}
}

// Each role says how many people and devices hold it, its addresses and its rights, and one of them whom and what it
// reaches; a Team without one is told how to make it, or that roles are off.
func TestUrAclRoleListsWhoHoldsEach(t *testing.T) {
	world, rights := newTestUrAclRoleWorld(t)
	inside, outside := sidecar.NewId(), sidecar.NewId()
	role := world.stand.access.Roles[0]
	role.Tag, role.Range, role.DeviceIds, role.Reach = "tag:design", "80.0/24", []sidecar.Id{inside, outside}, []int{0}
	role.People = append(role.People, &sidecar.TeamAccessPerson{Email: "gone@team.example"})
	world.stand.access.RoleRights = []*sidecar.TeamAccessRoleRights{{RoleId: rights.role, Rights: []string{"read"}, MemberIds: []sidecar.Id{world.ana}}}
	world.stand.access.Devices = append(world.stand.access.Devices, &sidecar.TeamAccessDevice{SidecarId: inside, Name: "studio", RangeRole: role.Key},
		&sidecar.TeamAccessDevice{SidecarId: outside, Name: "attic", RangeRole: role.Key, OutsideRange: true,
			LetIn: &sidecar.DeviceLetIn{Way: sidecar.DeviceLetInKey, KeyName: "build machines", Person: "ana@team.example"}})
	if code := world.run(nil, "role", "list"); code != urExitOk || !strings.Contains(world.out.String(), "Design ("+rights.role.String()+")  2 people, 2 devices, addresses 80.0/24, rights: read\n") {
		t.Errorf("the list: exit %d,\n%s%s", code, world.out, world.errs)
	}
	if code := world.run(nil, "role", "show", "Design"); code != urExitOk {
		t.Fatalf("exit %d, %s", code, world.errs)
	}
	for _, want := range []string{"  group: group:design\n", "  tag: tag:design\n", "  addresses: 80.0/24", "see the team's settings", "gone@team.example  (not in the team)",
		"studio", "attic", "its address is from before the role had its range", "let in by the key build machines of ana@team.example", "group:ops may dial on ip:10.1.0.0/16"} {
		if !strings.Contains(world.out.String(), want) {
			t.Errorf("the role doesn't say %q:\n%s", want, world.out)
		}
	}
	world.stand.access.Roles = world.stand.access.Roles[1:]
	for on, want := range map[bool]string{true: "no role of its own yet: ur acl role add", false: "--feature=team_roles"} {
		world.stand.access.OwnRolesOn = on
		if code := world.run(nil, "role"); code != urExitOk || !strings.Contains(world.out.String(), want) {
			t.Errorf("no role, on %t: exit %d, %s", on, code, world.out)
		}
	}
	if len(world.stand.planned) != 0 {
		t.Error("a read planned something")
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
