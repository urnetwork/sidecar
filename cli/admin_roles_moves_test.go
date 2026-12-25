package main

import (
	"context"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The list and a change's plan say whether a device's address moves with its role: a device outside its role's range is
// on its way in only where moves are on and the range has room; while they wait, the devices to update are named; and
// the change that turns moves on says so before it asks, a role's end too, which says what its devices' addresses do.
func TestUrAdminRolesSaysWhetherAddressesMove(t *testing.T) {
	older := sidecar.NewId()
	full := testUrAdminRole()
	full.HeldCount = full.HostCount
	on, ready := &sidecar.TeamAddressMovesAnswer{State: sidecar.TeamAddressMovesOn}, &sidecar.TeamAddressMovesAnswer{State: sidecar.TeamAddressMovesReady}
	waiting := &sidecar.TeamAddressMovesAnswer{State: sidecar.TeamAddressMovesWaiting}
	named := &sidecar.TeamAddressMovesAnswer{State: sidecar.TeamAddressMovesWaiting, Devices: []sidecar.Id{older}, DevicesMore: true}
	for _, test := range []struct {
		name  string
		role  *sidecar.TeamRoleAnswer
		moves *sidecar.TeamAddressMovesAnswer
		// what the list says, and what it does not
		says  string
		never string
		// what the plan of a change says before its question, "" for nothing of addresses
		plans string
		// what taking the role away asks
		asks string
	}{
		{name: "on", moves: on, says: "100.80.99.1, from before the role: it moves once it is on\n", never: "keeps the address", asks: "moves to that one's range"},
		{name: "on with a full range", role: full, moves: on, says: "it moves once the range has room\n", never: "keeps the address", asks: "moves to that one's range"},
		{name: "ready", moves: ready, says: "until the next change of a role", never: "it moves once", plans: "from this save on, a device's address moves", asks: "moves to that one's range"},
		{name: "waiting for no known device", moves: waiting, says: "is not known here", never: "it moves once", plans: "is not known here", asks: "its devices keep their addresses [y/N]"},
		{name: "waiting for devices", moves: named, says: "until these are updated: " + older.String() + ", and more\n", never: "it moves once", plans: "until these are updated: " + older.String(), asks: "its devices keep their addresses [y/N]"},
		{name: "a daemon from before moves", says: "100.80.99.1, from before the role\n", never: "address it has", asks: "its devices keep their addresses [y/N]"},
	} {
		role := test.role
		if role == nil {
			role = testUrAdminRole()
		}
		stand := &testUrAdminRolesStand{
			list: &sidecar.TeamRolesAnswer{Roles: []*sidecar.TeamRoleAnswer{role}, AddressMoves: test.moves},
			plan: &sidecar.TeamRolePlanAnswer{Digest: strings.Repeat("ab", 32), Role: role, Rules: &sidecar.AclSavePreviewAnswer{}, AddressMoves: test.moves},
		}
		cli, stdout := testUrAdminRolesCli(t, stand)
		run := func(arguments ...string) string {
			stdout.Reset()
			tty := &testTty{lines: []string{"no"}}
			cli.openTty = func() (urTty, error) { return tty, nil }
			if code := cli.main(context.Background(), append([]string{"ur", "admin", "roles"}, arguments...)); code != urExitOk {
				t.Fatalf("%s: %v: exit %d", test.name, arguments, code)
			}
			return stdout.String() + tty.written.String()
		}
		if listed := run("list"); !strings.Contains(listed, test.says) || strings.Contains(listed, test.never) {
			t.Errorf("%s: the list says\n%s", test.name, listed)
		}
		planned := run("set", "contractors", "--person=cleo@acme.example")
		if test.plans != "" && !strings.Contains(planned, test.plans) || test.plans == "" && strings.Contains(planned, "a device keeps the address") {
			t.Errorf("%s: the plan says\n%s", test.name, planned)
		}
		stand.plan = &sidecar.TeamRolePlanAnswer{Digest: strings.Repeat("ab", 32), Previous: role, Rules: &sidecar.AclSavePreviewAnswer{}, AddressMoves: test.moves}
		asked := run("rm", "contractors")
		if !strings.Contains(asked, test.asks) {
			t.Errorf("%s: the role's end asks\n%s", test.name, asked)
		}
		// turned on for the whole team and never off again, so it is told before the answer, which here is no
		turnsOn := strings.Index(asked, "from this save on, a device's address moves with its first role; that is not turned off again\n")
		if (0 <= turnsOn) != (test.moves == ready) || strings.Index(asked, "nothing changed\n") < turnsOn {
			t.Errorf("%s: the role's end says of the team's other devices\n%s", test.name, asked)
		}
	}
}
