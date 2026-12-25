// ur admin roles: what each word prints, asks, confirms and sends, over a stand-in daemon. The change itself is
// sidecar.SaveTeamRole's, whose own tests prove the record and the rules.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The roles methods with fixed answers, recording what they were asked.
type testUrAdminRolesStand struct {
	stateLock sync.Mutex
	calls     []string
	confirmed []bool
	params    []*sidecar.TeamRoleRequest
	list      *sidecar.TeamRolesAnswer
	plan      *sidecar.TeamRolePlanAnswer
}

func (self *testUrAdminRolesStand) methods() []*sidecar.DaemonMethod {
	answer := func(name string, confirm bool, reply func() any) *sidecar.DaemonMethod {
		return &sidecar.DaemonMethod{Name: name, Confirm: confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &sidecar.TeamRoleRequest{}
			if err := decodeUrParams(call, params); err != nil {
				return nil, err
			}
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.calls = append(self.calls, name)
			self.confirmed = append(self.confirmed, call.Confirmed)
			self.params = append(self.params, params)
			return reply(), nil
		}}
	}
	return []*sidecar.DaemonMethod{
		answer(urMethodAdminRolesList, false, func() any { return self.list }),
		answer(urMethodAdminRolesPlan, false, func() any { return self.plan }),
		answer(urMethodAdminRolesSave, true, func() any { return &sidecar.TeamRoleSaveAnswer{EntryVersion: 41} }),
	}
}

// What was asked since the last take.
func (self *testUrAdminRolesStand) taken() ([]string, []bool, []*sidecar.TeamRoleRequest) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	calls, confirmed, params := self.calls, self.confirmed, self.params
	self.calls, self.confirmed, self.params = nil, nil, nil
	return calls, confirmed, params
}

// A ur over a stand-in daemon serving stand's methods, and what it printed.
func testUrAdminRolesCli(t *testing.T, stand *testUrAdminRolesStand) (*urCli, *bytes.Buffer) {
	t.Helper()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range stand.methods() {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	return cli, stdout
}

func testUrAdminRole() *sidecar.TeamRoleAnswer {
	member, waiting := sidecar.NewId(), sidecar.NewId()
	return &sidecar.TeamRoleAnswer{
		RoleId: sidecar.NewId(), Name: "contractors", Group: "contractors", Tag: "contractors", Range: "100.80.32.0/24", HostCount: 254, HeldCount: 2, ManagementRole: "auditor",
		People: []*sidecar.TeamRolePersonAnswer{
			{Email: "cleo@acme.example", MemberId: &member, Role: "auditor"}, {Email: "eli@acme.example", MemberId: &waiting, Role: "member", ManagementDue: true}, {Email: "gone@acme.example"},
		},
		Reach: []*sidecar.AclTeamRoleReach{{To: []string{"tag:build"}, Ports: []string{"tcp:22"}, Allow: []string{"dial"}}, {To: []string{"repo:*"}, Allow: []string{"read", "dial"}}},
		Devices: []*sidecar.TeamRoleDeviceAnswer{
			{SidecarId: sidecar.NewId(), Address: "100.80.32.7", InRange: true}, {SidecarId: sidecar.NewId(), Address: "100.80.99.1"}, {SidecarId: sidecar.NewId()},
		},
	}
}

// add shows the role as it will be, signs nothing with no terminal or on a no, and on a yes saves the very change it
// showed, confirmed and with its digest; set and rm ask for theirs the same way.
func TestUrAdminRolesSavesOnlyWhatWasShownAfterAYes(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	role := testUrAdminRole()
	rules := &sidecar.AclSavePreviewAnswer{
		RulesAdded:  []string{sidecar.NewId().String()},
		Resolutions: []*sidecar.AclSaveResolutionAnswer{{Kind: "user", Text: "cleo@acme.example", Id: role.People[0].MemberId.String(), Role: "auditor", PreviousId: sidecar.NewId().String()}},
	}
	stand := &testUrAdminRolesStand{plan: &sidecar.TeamRolePlanAnswer{Digest: digest, Role: role, Rules: rules}}
	cli, stdout := testUrAdminRolesCli(t, stand)
	add := []string{"ur", "admin", "roles", "add", "contractors", "--range=/24", "--person=cleo@acme.example", "--person=eli@acme.example",
		"--reach=tag:build#tcp:22,tcp:443", "--reach=group:ops,tag:db", "--manages=auditor"}
	if code := cli.main(context.Background(), add); code != urExitFailed {
		t.Fatalf("with no terminal: exit %d", code)
	}
	if calls, _, _ := stand.taken(); len(calls) != 0 {
		t.Fatalf("with no terminal it sent %v", calls)
	}
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"no"}}, nil }
	if code := cli.main(context.Background(), add); code != urExitOk {
		t.Fatalf("on a no: exit %d", code)
	}
	if calls, _, _ := stand.taken(); !slices.Equal(calls, []string{urMethodAdminRolesPlan}) || !strings.Contains(stdout.String(), "nothing changed") {
		t.Fatalf("on a no it sent %v and printed\n%s", calls, stdout.String())
	}
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	if code := cli.main(context.Background(), add); code != urExitOk {
		t.Fatalf("on a yes: exit %d", code)
	}
	calls, confirmed, params := stand.taken()
	if !slices.Equal(calls, []string{urMethodAdminRolesPlan, urMethodAdminRolesSave}) || confirmed[0] || !confirmed[1] || params[0].Digest != "" || params[1].Digest != digest {
		t.Fatalf("on a yes it sent %v, confirmed %v", calls, confirmed)
	}
	params[1].Digest = ""
	planned, _ := json.Marshal(params[0])
	saved, _ := json.Marshal(params[1])
	want := `{"name":"contractors","new":true,"range":"/24","add_people":["cleo@acme.example","eli@acme.example"],"add_reach":[{"to":["tag:build"],"ports":["tcp:22","tcp:443"]},{"to":["group:ops","tag:db"]}],"management_role":"auditor"}`
	if string(planned) != want || !bytes.Equal(planned, saved) {
		t.Fatalf("it planned %s\nand saved %s\nwant %s", planned, saved, want)
	}
	for _, line := range []string{
		"contractors 100.80.32.0/24, 2 of 254", "in force from the base at 41", "1 rules added, 0 removed\n",
		// the member the server's directory names for an email, and the one it named before
		"user cleo@acme.example is member " + rules.Resolutions[0].Id + " (auditor)", "previously " + rules.Resolutions[0].PreviousId,
	} {
		if text := stdout.String(); !strings.Contains(text, line) || strings.Contains(text, "stays auditor") {
			t.Errorf("%q is not in, or someone stays auditor in\n%s", line, text)
		}
	}

	set := []string{"ur", "admin", "roles", "set", "contractors", "--no-person=eli@acme.example", "--no-reach=tag:build#tcp:22", "--manages=none"}
	if code := cli.main(context.Background(), set); code != urExitOk {
		t.Fatalf("set: exit %d", code)
	}
	_, _, params = stand.taken()
	if asked := params[0]; asked.New || asked.Remove || !slices.Equal(asked.RemovePeople, []string{"eli@acme.example"}) || len(asked.RemoveReach) != 1 || asked.ManagementRole != "none" {
		t.Fatalf("set asked %+v", asked)
	}
	stand.plan = &sidecar.TeamRolePlanAnswer{Digest: digest, Previous: role, Rules: rules}
	stdout.Reset()
	if code := cli.main(context.Background(), []string{"ur", "admin", "roles", "rm", "contractors"}); code != urExitOk {
		t.Fatalf("rm: exit %d", code)
	}
	if calls, _, params = stand.taken(); len(calls) != 2 || !params[1].Remove || params[1].Name != "contractors" {
		t.Fatalf("rm sent %v", calls)
	}
	// the role's end signs nobody out of a built-in role: cleo has the auditor's rights, eli never got them
	if text := stdout.String(); strings.Count(text, " stays auditor until ur admin members role ") != 1 ||
		!strings.Contains(text, "person cleo@acme.example stays auditor until ur admin members role "+role.People[0].MemberId.String()) {
		t.Errorf("rm printed\n%s", text)
	}

	// what stops a save stops it before the question
	for _, plan := range []*sidecar.TeamRolePlanAnswer{
		{Digest: digest, Role: role, Rules: rules, FailedTestCount: 1}, {Digest: digest, Role: role, Rules: rules, PreviewOnly: true},
		{Role: role, Rules: rules}, {Digest: digest, Rules: rules}, {Digest: digest, Role: role},
	} {
		stand.plan = plan
		if code := cli.main(context.Background(), add); code == urExitOk {
			t.Errorf("%+v: exit %d", plan, code)
		}
		if calls, _, _ := stand.taken(); slices.Contains(calls, urMethodAdminRolesSave) {
			t.Errorf("%+v: it saved", plan)
		}
	}
	for _, args := range [][]string{
		{"ur", "admin", "roles", "add", "contractors", "--reach=#tcp:22"}, {"ur", "admin", "roles", "add", "contractors", "--reach=tag:build#"}, {"ur", "admin", "roles", "add", "contractors", "--manages=king"},
	} {
		if code := cli.main(context.Background(), args); code == urExitOk {
			t.Errorf("%v: exit %d", args, code)
		}
	}
	if calls, _, _ := stand.taken(); len(calls) != 0 {
		t.Errorf("an unreadable change sent %v", calls)
	}
}

// With no word the roles print with their range, use, people, access and devices, unconfirmed, and none says so.
func TestUrAdminRolesListsTheRoles(t *testing.T) {
	role := testUrAdminRole()
	stand := &testUrAdminRolesStand{list: &sidecar.TeamRolesAnswer{Roles: []*sidecar.TeamRoleAnswer{role}}}
	cli, stdout := testUrAdminRolesCli(t, stand)
	if code := cli.main(context.Background(), []string{"ur", "admin", "roles"}); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	if calls, confirmed, _ := stand.taken(); !slices.Equal(calls, []string{urMethodAdminRolesList}) || confirmed[0] {
		t.Fatalf("it sent %v, confirmed %v", calls, confirmed)
	}
	for _, line := range []string{
		"contractors 100.80.32.0/24, 2 of 254 addresses in use; group:contractors, tag:contractors", "manages as auditor", "person cleo@acme.example\n",
		"person eli@acme.example, member until ur admin members role " + role.People[1].MemberId.String() + " auditor", "person gone@acme.example, no member",
		"reaches tag:build#tcp:22\n", "reaches repo:* (read, dial)", role.Devices[0].SidecarId.String() + " 100.80.32.7\n", "100.80.99.1, from before the role", "no address yet",
	} {
		if !strings.Contains(stdout.String(), line) {
			t.Errorf("%q is not in\n%s", line, stdout.String())
		}
	}
	stand.list = &sidecar.TeamRolesAnswer{}
	if code := cli.main(context.Background(), []string{"ur", "admin", "roles", "list"}); code != urExitOk || !strings.Contains(stdout.String(), "no role of the team's own") {
		t.Errorf("no role printed:\n%s", stdout.String())
	}
}

// The save is a Confirm method, so only a person's confirmed control call runs it, never MCP; the list and the plan are
// not. A target hosting no network serves none.
func TestUrAdminRolesSaveIsConfirmOnly(t *testing.T) {
	confirmed := map[string]bool{}
	for _, method := range urAdminRolesMethods(&urDaemonNetwork{daemon: &sidecar.Daemon{}}) {
		confirmed[method.Name] = method.Confirm
	}
	if len(confirmed) != 3 || !confirmed[urMethodAdminRolesSave] || confirmed[urMethodAdminRolesPlan] || confirmed[urMethodAdminRolesList] {
		t.Errorf("the methods' confirmations: %v", confirmed)
	}
	if methods := urAdminRolesMethods(&testUrDaemonTarget{}); len(methods) != 0 {
		t.Error("a target with no network serves the roles methods")
	}
}
