// What ur says of the addresses of a Team's devices, in the roles' list and before the question of each change. Synthetic
// values only.

package cli

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The list and a change's plan say whether a device's address moves with its role: a device outside its role's range is
// on its way in only where moves are on; while they wait, the devices to update are named; and the change that turns
// moves on says so before it asks, a role's end too.
func TestUrAclRoleSaysWhetherAddressesMove(t *testing.T) {
	older := sidecar.NewId()
	const turnsOn = "From this save on, a device's address moves with its role. That can't be turned off again.\n"
	for _, test := range []struct {
		name  string
		moves *sidecar.TeamAddressMovesAnswer
		// what the list and the role say, and what neither does
		says  string
		shows string
		never string
		// what the plan of a change says before its question, "" for nothing of addresses
		plans string
	}{
		{name: "on", moves: &sidecar.TeamAddressMovesAnswer{State: sidecar.TeamAddressMovesOn}, shows: "from before the role had its range, and moves once the device is on and the range has room)\n", never: "keeps the address"},
		{name: "ready", moves: &sidecar.TeamAddressMovesAnswer{State: sidecar.TeamAddressMovesReady}, says: "until the next change of a role", shows: "from before the role had its range)\n", never: "moves once", plans: turnsOn},
		{name: "waiting for no known device", moves: &sidecar.TeamAddressMovesAnswer{State: sidecar.TeamAddressMovesWaiting}, says: "once an Owner or Admin changes a role and every device",
			shows: "from before the role had its range)\n", never: "moves once", plans: "once an Owner or Admin changes a role and every device"},
		{name: "waiting for devices", moves: &sidecar.TeamAddressMovesAnswer{State: sidecar.TeamAddressMovesWaiting, Devices: []sidecar.Id{older}, DevicesMore: true},
			says: "until these are updated: device " + older.String() + ", and more\n", shows: "from before the role had its range)\n", never: "moves once", plans: "until these are updated: device " + older.String()},
		{name: "a team whose roles have no range", shows: "from before the role had its range)\n", never: "keeps the address"},
	} {
		world, _ := newTestUrAclRoleWorld(t)
		access, outside := world.stand.access, sidecar.NewId()
		role := access.Roles[0]
		role.Range, role.DeviceIds, access.AddressMoves = "80.0/24", []sidecar.Id{outside}, test.moves
		access.Devices = append(access.Devices, &sidecar.TeamAccessDevice{SidecarId: outside, Name: "attic", RangeRole: role.Key, OutsideRange: true})
		world.stand.plans[0].AddressMoves = test.moves
		for want, words := range map[string][]string{test.says: {"role", "list"}, test.shows: {"role", "show", "Design"}} {
			if code := world.run(nil, words...); code != urExitOk || !strings.Contains(world.out.String(), want) || strings.Contains(world.out.String(), test.never) {
				t.Errorf("%s: %v: exit %d,\n%s%s", test.name, words, code, world.out, world.errs)
			}
		}
		for _, words := range [][]string{{"role", "range", "Design", "24"}, {"role", "remove", "Design"}} {
			if code := world.run([]string{"no"}, words...); code != urExitOk {
				t.Fatalf("%s: %v: exit %d, %s", test.name, words, code, world.errs)
			}
			planned := world.out.String()
			if !strings.Contains(planned, test.plans) || test.plans == "" && strings.Contains(planned, "address") {
				t.Errorf("%s: the plan of %v says\n%s", test.name, words, planned)
			}
			// turned on for the whole team and never off again, so it is told before the answer, which here is no
			said := strings.Index(planned, turnsOn)
			if (0 <= said) != (test.plans == turnsOn) || strings.Index(planned, "nothing changed\n") < said {
				t.Errorf("%s: %v says of the team's other devices\n%s", test.name, words, planned)
			}
		}
	}
}

// A plan names each device that its rules have elsewhere, by its name and its person's address, from where and to where;
// what can't have one yet waits, and while addresses don't move nothing is said to move.
func TestUrAclPlanNamesTheDevicesThatMove(t *testing.T) {
	world, _ := newTestUrAclRoleWorld(t)
	device, member, waiter := world.stand.access.Devices[0], "kim@team.example", sidecar.NewId()
	moving := []*sidecar.TeamAddressMoveAnswer{
		{SidecarId: device.SidecarId, Address: "100.80.9.7", Role: "role:x", Range: "100.80.80.0/24"},
		{SidecarId: waiter, Address: "100.80.80.9", Waits: true},
	}
	for state, want := range map[string][]string{
		sidecar.TeamAddressMovesOn: {
			"These devices change their address, and their connections start again:\n", "  device kims-laptop of " + member + ": 100.80.9.7 to an address in 100.80.80.0/24\n",
			"  device " + waiter.String() + ": 100.80.80.9 to an address outside the roles' ranges, once it can have one\n", "  and 3 more\n",
		},
		sidecar.TeamAddressMovesWaiting: {"By these rules other addresses are due, and nothing moves yet:\n", "  device kims-laptop of " + member + ": 100.80.9.7 to an address in 100.80.80.0/24\n"},
	} {
		world.stand.plans[0].AddressMoves = &sidecar.TeamAddressMovesAnswer{State: state, Moving: moving, MovingCount: 5}
		if code := world.run([]string{"no"}, "role", "range", "Design", "24"); code != urExitOk {
			t.Fatalf("exit %d, %s", code, world.errs)
		}
		for _, line := range want {
			if !strings.Contains(world.out.String(), line) {
				t.Errorf("%s: the plan doesn't say %q:\n%s", state, line, world.out)
			}
		}
		if state == sidecar.TeamAddressMovesWaiting && strings.Contains(world.out.String(), "connections start again") {
			t.Errorf("addresses that wait are said to move:\n%s", world.out)
		}
	}
}
