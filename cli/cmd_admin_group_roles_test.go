// ur admin group-roles: it lists who waits and who left with why not, and a change goes out only after a yes, step by step
// and by the digest of what was shown, about nobody but those named. Synthetic values only.

package cli

import (
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

const testUrSalesGroup = "group:sales-0123456789ab@directory"

// A daemon's answers for roles that follow groups, and what it was told to sign, in order.
type testUrGroupRoleStand struct {
	read  *sidecar.DirectoryRoles
	reply *sidecar.DaemonTeamRoleReply
	made  []string
}

func (self *testUrGroupRoleStand) methods(stand *testUrAclEditStand) []*sidecar.DaemonMethod {
	rights := func(call *sidecar.DaemonCall) (*sidecar.DaemonTeamRightsParams, error) {
		params := &sidecar.DaemonTeamRightsParams{}
		return params, decodeUrParams(call, params)
	}
	follow := func(call *sidecar.DaemonCall) (*sidecar.DaemonTeamFollowParams, error) {
		params := &sidecar.DaemonTeamFollowParams{}
		return params, decodeUrParams(call, params)
	}
	return []*sidecar.DaemonMethod{
		stand.method(sidecar.DaemonMethodTeamDirectory, false, func(call *sidecar.DaemonCall) (any, error) { return self.read, nil }),
		stand.method(sidecar.DaemonMethodTeamRightsPlan, false, func(call *sidecar.DaemonCall) (any, error) {
			_, err := rights(call)
			return &sidecar.SidecarRightsPlan{Needed: 1, Digest: "r1"}, err
		}),
		stand.method(sidecar.DaemonMethodTeamRightsChange, true, func(call *sidecar.DaemonCall) (any, error) {
			params, err := rights(call)
			names := []string{}
			for _, memberId := range params.MemberIds {
				names = append(names, params.Addresses[memberId])
			}
			slices.Sort(names)
			self.made = append(self.made, "rights "+strings.Join(names, " ")+" by "+params.Digest)
			return self.reply, err
		}),
		stand.method(sidecar.DaemonMethodTeamDirectoryFollowPlan, false, func(call *sidecar.DaemonCall) (any, error) {
			_, err := follow(call)
			return &sidecar.SidecarFollowPlan{Needed: 2, Digest: "f1"}, err
		}),
		stand.method(sidecar.DaemonMethodTeamDirectoryFollow, true, func(call *sidecar.DaemonCall) (any, error) {
			params, err := follow(call)
			self.made = append(self.made, "follow "+params.Group+" by "+params.Digest)
			return self.reply, err
		}),
	}
}

// A Team whose Sales desk, which lets devices in, follows Sales: ana and kim wait, and one more who has no device.
func newTestUrGroupRoleWorld(t *testing.T) (*testUrAclWorld, *testUrGroupRoleStand) {
	t.Helper()
	groups := &testUrGroupRoleStand{reply: &sidecar.DaemonTeamRoleReply{Position: 7}}
	world := newTestUrAclWorld(t, groups.methods)
	roleId := sidecar.NewId()
	key := "role:" + roleId.String()
	person := func(id sidecar.Id, email string, reason string) *sidecar.DirectoryRolePerson {
		return &sidecar.DirectoryRolePerson{MemberId: id, Email: email, Group: testUrSalesGroup, GroupName: "Sales", RoleKey: key, Reason: reason}
	}
	groups.read = &sidecar.DirectoryRoles{Connected: true, SyncOn: true, MayChange: true,
		Roles: []*sidecar.DirectoryRole{
			{Key: key, Kind: sidecar.TeamAccessRoleOwn, Name: "Sales desk", Group: testUrSalesGroup, Signed: true, Manages: true, RoleId: &roleId, PolicyGroup: "group:desk", Rights: []string{"devices"}},
			{Key: "built_in:admin", Kind: sidecar.TeamAccessRoleBuiltIn, Name: "admin", Manages: true},
		},
		Groups: []*sidecar.DirectoryRoleGroup{
			{Group: testUrSalesGroup, Name: "Sales", PersonCount: 3, OutsideCount: 1, RoleKey: key},
			{Group: "group:it-ba9876543210@directory", Name: "IT", PersonCount: 1}, {Group: "group:it-cccccccccccc@directory", Name: "it"},
		},
		Waiting: []*sidecar.DirectoryRolePerson{
			person(world.ana, "ana@team.example", ""), person(world.kim, "kim@team.example", ""), person(sidecar.NewId(), "lee@team.example", sidecar.DirectoryRoleNoDevice),
		},
		Leaving: []*sidecar.DirectoryRolePerson{person(sidecar.NewId(), "max@team.example", sidecar.DirectoryRoleWaits)},
	}
	return world, groups
}

func TestUrAdminGroupRolesLists(t *testing.T) {
	world, groups := newTestUrGroupRoleWorld(t)
	if code := world.ur(nil, "admin", "group-roles"); code != urExitOk {
		t.Fatalf("exit %d, %s", code, world.errs)
	}
	for _, want := range []string{
		"  Sales, 3 people and 1 who aren't in the team: Sales desk\n", "  IT, 1 person\n", "kim@team.example, member " + world.kim.String() + ": Sales desk, by the group Sales\n",
		"Not now: none of their devices is let in", "Left the group and still have the role", "max@team.example",
	} {
		if !strings.Contains(world.out.String(), want) {
			t.Errorf("it doesn't show %q:\n%s", want, world.out)
		}
	}
	groups.read = &sidecar.DirectoryRoles{}
	if code := world.ur(nil, "admin", "group-roles", "list"); code != urExitOk || !strings.Contains(world.out.String(), "ur admin idp") {
		t.Errorf("no provider: exit %d, %s", code, world.out)
	}
}

func TestUrAdminGroupRolesGivesWhomItNames(t *testing.T) {
	world, groups := newTestUrGroupRoleWorld(t)
	give := []string{"admin", "group-roles", "give", "Kim@team.example"}
	if code := world.ur(nil, give...); code != urExitFailed || len(groups.made) != 0 {
		t.Fatalf("no terminal: exit %d, made %q", code, groups.made)
	}
	if code := world.ur([]string{"n"}, give...); code != urExitOk || len(groups.made) != 0 || len(world.stand.saved) != 0 {
		t.Fatalf("a no: exit %d, made %q, %d saves", code, groups.made, len(world.stand.saved))
	}
	if text := world.out.String(); !strings.Contains(text, "  + kim@team.example, member "+world.kim.String()+": Sales desk, by the group Sales\n      devices: kims-laptop\n") || strings.Contains(text, "ana@team.example, member") {
		t.Errorf("it names:\n%s", text)
	}
	if code := world.ur([]string{"y"}, give...); code != urExitOk || !slices.Equal(groups.made, []string{"rights kim@team.example by r1"}) || len(world.stand.saved) != 1 ||
		world.stand.saved[0].Digest != "d1" || len(world.stand.saved[0].Editing.Edits) != 1 || world.stand.saved[0].Editing.Edits[0].Email != "kim@team.example" {
		t.Fatalf("a yes: exit %d, made %q, %d saves, %s", code, groups.made, len(world.stand.saved), world.errs)
	}
	groups.made = nil
	if code := world.ur([]string{"y"}, "admin", "group-roles", "give", "--all"); code != urExitOk || !slices.Equal(groups.made, []string{"rights ana@team.example kim@team.example by r1"}) {
		t.Errorf("all: exit %d, made %q, %s", code, groups.made, world.errs)
	}
	groups.made = nil
	for want, words := range map[string][]string{
		"none of their devices is let in":   {"give", "lee@team.example"},
		"doesn't wait for the role":         {"give", "max@team.example"},
		"waits for signatures":              {"take", "max@team.example"},
		"no role by a group that they left": {"take", "ana@team.example"},
	} {
		if code := world.ur([]string{"y"}, append([]string{"admin", "group-roles"}, words...)...); code != urExitFailed || !strings.Contains(world.errs.String(), want) || len(groups.made) != 0 {
			t.Errorf("%q: exit %d, made %q, %s", words, code, groups.made, world.errs)
		}
	}
	groups.read.MayChange = false
	if code := world.ur([]string{"y"}, give...); code != urExitFailed || !strings.Contains(world.errs.String(), "only the team's Owners and Admins") {
		t.Errorf("nobody who may: exit %d, %s", code, world.errs)
	}
}

// A warning of the access rules takes a yes of its own, before the change's.
func TestUrAdminGroupRolesAsksForEachWarning(t *testing.T) {
	world, groups := newTestUrGroupRoleWorld(t)
	world.stand.plans[0].Warnings = []*sidecar.AclPolicyWarning{{Id: sidecar.AclPolicyWarnAdmins, Hard: true, Members: []sidecar.Id{world.ana}}}
	if code := world.ur([]string{"n"}, "admin", "group-roles", "give", "kim@team.example"); code != urExitOk || len(groups.made)+len(world.stand.saved) != 0 {
		t.Errorf("a no to the warning: exit %d, made %q, %d saves", code, groups.made, len(world.stand.saved))
	}
	if code := world.ur([]string{"y", "y"}, "admin", "group-roles", "give", "kim@team.example"); code != urExitOk || len(groups.made) != 1 || len(world.stand.saved) != 1 {
		t.Errorf("two yeses: exit %d, made %q, %d saves, %s", code, groups.made, len(world.stand.saved), world.errs)
	}
}

func TestUrAdminGroupRolesFollows(t *testing.T) {
	world, groups := newTestUrGroupRoleWorld(t)
	groups.reply = &sidecar.DaemonTeamRoleReply{ProposalId: "abcd"}
	if code := world.ur([]string{"y"}, "admin", "group-roles", "follow", "Admin", "group:it-ba9876543210@directory"); code != urExitOk ||
		!slices.Equal(groups.made, []string{"follow group:it-ba9876543210@directory by f1"}) || len(world.stand.saved) != 1 ||
		!strings.Contains(world.out.String(), "The role Admin follows the group IT.") || !strings.Contains(world.out.String(), "once 2 admins have signed it") {
		t.Fatalf("exit %d, made %q, %s%s", code, groups.made, world.out, world.errs)
	}
	groups.made = nil
	if code := world.ur([]string{"y"}, "admin", "group-roles", "unfollow", "sales desk"); code != urExitOk || !slices.Equal(groups.made, []string{"follow  by f1"}) {
		t.Errorf("unfollow: exit %d, made %q, %s", code, groups.made, world.errs)
	}
	groups.made = nil
	for want, words := range map[string][]string{
		"more than one group":             {"follow", "admin", "IT"},
		"nobody becomes an Owner":         {"follow", "owner", "Sales"},
		"tells of no group":               {"follow", "admin", "Legal"},
		"no role Boss":                    {"follow", "Boss", "Sales"},
		"the role Admin follows no group": {"unfollow", "admin"},
	} {
		if code := world.ur([]string{"y"}, append([]string{"admin", "group-roles"}, words...)...); code != urExitFailed || !strings.Contains(world.errs.String(), want) || len(groups.made) != 0 {
			t.Errorf("%q: exit %d, made %q, %s", words, code, groups.made, world.errs)
		}
	}
	// a refusal in the answer isn't a change that was made
	groups.reply = &sidecar.DaemonTeamRoleReply{Refusal: &sidecar.DaemonDeviceRefusal{Code: "presence_required"}}
	if code := world.ur([]string{"y"}, "admin", "group-roles", "unfollow", "sales desk"); code != urExitFailed || strings.Contains(world.out.String(), "Done.") {
		t.Errorf("refused: exit %d, %s", code, world.out)
	}
}
