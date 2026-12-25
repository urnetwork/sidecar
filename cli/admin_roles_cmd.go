// ur admin roles (§7.5, §8.5, §17.4; DESIGN-UI.md's TM5 and TM6; owner decisions 909, 911): a Team's own roles, each with
// an IPv4 range of the network's block, beside the seven built-in ones that ur admin members role gives.
//
//	ur admin roles [list] [--network=<network>]
//	ur admin roles add <name> [--range=<range>] [--group=<group>] [--person=<email>]... [--reach=<access>]...
//	                          [--manages=<role>] [--network=<network>]
//	ur admin roles set <name> [--range=<range>] [--person=<email>]... [--no-person=<email>]... [--reach=<access>]...
//	                          [--no-reach=<access>]... [--manages=<role>] [--network=<network>]
//	ur admin roles rm <name> [--network=<network>]
//
// list prints each role with its range, how much of it is in use, its people, what it reaches and the devices whose first
// role it is, as the newest verified base holds them. add makes a role: people are named by email, a server joins with an
// auth key of tag:<name>, and an access is what the role reaches, <to>[,<to>][#<ports>], <to> a selector or resource of
// the team's rules (§8.4) and <ports> as they write them, tcp:22,tcp:443, any without. A range is a prefix of the block,
// or a size alone, /24 to /20; without one a role takes a free /24. --manages names the built-in role whose management
// rights its people are given, none for none, and each person holds them once ur admin members role signs that role for
// them. set changes a role, its range only so that every device in it stays in it; rm takes it away.
//
// A device's address moves with its first role: into the new one's range, or out of every range with none, by a statement
// the device signs itself once it is on. That waits until every device of the team runs a version that can read a move:
// until then a device keeps its address, and the list says so and which devices to update. The first save after that
// turns moves on for the team, for good, and says so before its question.
//
// Each shows what changes, the save of the team's rules under it as ur acl push shows its own, with the member each new
// email names, and who keeps management rights the role no longer gives, which only ur admin members role takes back. Then
// it asks on /dev/tty, and signs through a Confirm method: the daemon of an Owner's or Admin's
// device, whose member directory read names the people's members as ur acl push's does, writes the role's record and the
// team's rules in one config head (sidecar.SaveTeamRole). The daemon refuses a caller with a harness process among its
// ancestors, by the pid it read off the socket, and no MCP tool reaches any of it.

package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The control methods ur admin roles calls.
const (
	urMethodAdminRolesList = "admin.roles.list"
	urMethodAdminRolesPlan = "admin.roles.plan"
	urMethodAdminRolesSave = "admin.roles.save"
)

var _ = registerUrAdminPart(&urAdminPart{
	word: "roles",
	usage: []string{
		"  ur admin roles [list] [--network=<network>]",
		"  ur admin roles add <name> [--range=<range>] [--group=<group>] [--person=<email>]... [--reach=<access>]... [--manages=<role>] [--network=<network>]",
		"  ur admin roles set <name> [--range=<range>] [--person=<email>]... [--no-person=<email>]... [--reach=<access>]... [--no-reach=<access>]... [--manages=<role>] [--network=<network>]",
		"  ur admin roles rm <name> [--network=<network>]",
	},
	run: runUrAdminRoles,
})

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urAdminRolesMethods)
}

// The roles methods over target's networks, when it hosts them.
func urAdminRolesMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	network, ok := target.(*urDaemonNetwork)
	if !ok || network.daemon == nil {
		return nil
	}
	request := func(call *sidecar.DaemonCall) (*sidecar.TeamRoleRequest, *sidecar.TeamRoleChange, error) {
		params := &sidecar.TeamRoleRequest{}
		if err := decodeUrParams(call, params); err != nil {
			return nil, nil, err
		}
		change, err := params.Change()
		return params, change, err
	}
	return []*sidecar.DaemonMethod{
		{
			Name:    urMethodAdminRolesList,
			Network: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				views, err := call.Sidecar.TeamRoles(ctx)
				if err != nil {
					return nil, err
				}
				moves, err := call.Sidecar.TeamAddressMoves()
				if err != nil {
					return nil, err
				}
				answer := sidecar.TeamRolesAnswerOf(views)
				answer.AddressMoves = moves.Answer()
				return answer, nil
			},
		},
		{
			Name:    urMethodAdminRolesPlan,
			Network: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params, change, err := request(call)
				if err != nil {
					return nil, err
				}
				return sidecar.TeamRolePlanAnswerOf(call.Sidecar.PlanTeamRole(ctx, change, network.aclSubjects(params.Members)))
			},
		},
		{
			Name:    urMethodAdminRolesSave,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params, change, err := request(call)
				if err != nil {
					return nil, err
				}
				if call.Sidecar.HarnessAncestor(ctx, urCallPid(call)) {
					return nil, errors.New("ur admin roles is refused under a harness process")
				}
				digest, err := params.PlanDigest()
				if err != nil {
					return nil, err
				}
				// a person confirmed it on /dev/tty or in the app, which the Confirm method holds the call to
				pin, err := call.Sidecar.SaveTeamRole(ctx, change, digest, sidecar.SidecarActConfirmed, network.aclSubjects(params.Members))
				if err != nil {
					return nil, err
				}
				return &sidecar.TeamRoleSaveAnswer{EntryVersion: pin.GetVersion()}, nil
			},
		},
	}
}

// --reach's and --no-reach's accesses: <to>[,<to>][#<ports>].
func urAdminRoleReachOf(texts []string) ([]*sidecar.AclTeamRoleReach, error) {
	reaches := []*sidecar.AclTeamRoleReach{}
	for _, text := range texts {
		to, ports, hasPorts := strings.Cut(text, "#")
		if to == "" || (hasPorts && ports == "") {
			return nil, fmt.Errorf("an access is <to>[,<to>][#<ports>], such as tag:build#tcp:22: %q", text)
		}
		reach := &sidecar.AclTeamRoleReach{To: strings.Split(to, ",")}
		if hasPorts {
			reach.Ports = strings.Split(ports, ",")
		}
		reaches = append(reaches, reach)
	}
	return reaches, nil
}

// An access as --reach takes it, with what it lets do where that is more than dialing.
func urAdminRoleReachLine(reach *sidecar.AclTeamRoleReach) string {
	line := strings.Join(reach.To, ",")
	if len(reach.Ports) != 0 {
		line += "#" + strings.Join(reach.Ports, ",")
	}
	if len(reach.Allow) != 1 || reach.Allow[0] != "dial" {
		line += " (" + strings.Join(reach.Allow, ", ") + ")"
	}
	return line
}

// What the roles' list and a change's plan say of addresses that do not move with their devices' roles yet, "" where
// they do and from a daemon from before moves. planned is a change, whose save turns moves on where every device is ready.
func urAdminRoleMovesLine(moves *sidecar.TeamAddressMovesAnswer, planned bool) string {
	switch {
	case moves == nil || moves.State == sidecar.TeamAddressMovesOn:
		return ""
	case moves.State == sidecar.TeamAddressMovesReady && planned:
		return "from this save on, a device's address moves with its first role; that is not turned off again"
	case moves.State == sidecar.TeamAddressMovesReady:
		return "a device keeps the address it has until the next change of a role, which lets addresses move with roles"
	case len(moves.Devices) == 0:
		return "a device keeps the address it has: whether every device of the team can take a move yet is not known here"
	}
	ids := make([]string, 0, len(moves.Devices))
	for _, sidecarId := range moves.Devices {
		ids = append(ids, sidecarId.String())
	}
	if moves.DevicesMore {
		ids = append(ids, "and more")
	}
	return "a device keeps the address it has until these are updated: " + strings.Join(ids, ", ")
}

// Prints a role: its range and use, its people, its access and its devices, with moves saying whether one outside the
// range is on its way into it.
func (self *urCli) printAdminRole(role *sidecar.TeamRoleAnswer, moves *sidecar.TeamAddressMovesAnswer) {
	self.printf("%s %s, %d of %d addresses in use; group:%s, tag:%s\n", role.Name, role.Range, role.HeldCount, role.HostCount, role.Group, role.Tag)
	if role.ManagementRole != "" {
		self.printf("  manages as %s\n", role.ManagementRole)
	}
	for _, person := range role.People {
		switch {
		case person.MemberId == nil:
			self.printf("  person %s, no member of the team\n", person.Email)
		case person.ManagementDue:
			self.printf("  person %s, %s until ur admin members role %s %s\n", person.Email, person.Role, person.MemberId, role.ManagementRole)
		default:
			self.printf("  person %s\n", person.Email)
		}
	}
	for _, reach := range role.Reach {
		self.printf("  reaches %s\n", urAdminRoleReachLine(reach))
	}
	if role.Further {
		self.printf("  reaches more by the team's rules, which ur acl push writes\n")
	}
	for _, device := range role.Devices {
		switch {
		case device.Address == "":
			self.printf("  device %s, no address yet\n", device.SidecarId)
		case !device.InRange && moves != nil && moves.State == sidecar.TeamAddressMovesOn && role.HeldCount < role.HostCount:
			self.printf("  device %s %s, from before the role: it moves once it is on\n", device.SidecarId, device.Address)
		case !device.InRange && moves != nil && moves.State == sidecar.TeamAddressMovesOn:
			self.printf("  device %s %s, from before the role: it moves once the range has room\n", device.SidecarId, device.Address)
		case !device.InRange:
			self.printf("  device %s %s, from before the role\n", device.SidecarId, device.Address)
		default:
			self.printf("  device %s %s\n", device.SidecarId, device.Address)
		}
	}
}

// Prints who keeps the built-in role previous gave its people management rights by, though role, nil for one taken away,
// no longer gives them those: the change signs nobody out of a built-in role.
func (self *urCli) printAdminRoleRightsKept(previous *sidecar.TeamRoleAnswer, role *sidecar.TeamRoleAnswer) {
	if previous == nil || previous.ManagementRole == "" {
		return
	}
	for _, person := range previous.People {
		if person.MemberId == nil || person.Role != previous.ManagementRole {
			continue
		}
		if role != nil && role.ManagementRole == previous.ManagementRole &&
			slices.ContainsFunc(role.People, func(other *sidecar.TeamRolePersonAnswer) bool { return other.Email == person.Email }) {
			continue
		}
		self.printf("  person %s stays %s until ur admin members role %s gives them another\n", person.Email, person.Role, person.MemberId)
	}
}

// Lists the roles, or plans a change, shows it and saves it after a yes on /dev/tty.
func runUrAdminRoles(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params := &sidecar.TeamRoleRequest{Network: urOptionString(options, "--network")}
	params.New, params.Remove = urOptionBool(options, "add"), urOptionBool(options, "rm")
	if !params.New && !params.Remove && !urOptionBool(options, "set") {
		reply := &sidecar.TeamRolesAnswer{}
		if err := cli.callDaemon(ctx, urMethodAdminRolesList, params, false, reply); err != nil {
			return err
		}
		if len(reply.Roles) == 0 {
			cli.printf("no role of the team's own: ur admin roles add makes one, beside the seven built in\n")
		}
		for _, role := range reply.Roles {
			cli.printAdminRole(role, reply.AddressMoves)
		}
		if line := urAdminRoleMovesLine(reply.AddressMoves, false); line != "" && len(reply.Roles) != 0 {
			cli.printf("%s\n", line)
		}
		return nil
	}
	params.Name, params.Range, params.Group = urOptionString(options, "<name>"), urOptionString(options, "--range"), urOptionString(options, "--group")
	params.AddPeople, params.RemovePeople = urOptionStrings(options, "--person"), urOptionStrings(options, "--no-person")
	params.ManagementRole = urOptionString(options, "--manages")
	var err error
	if params.AddReach, err = urAdminRoleReachOf(urOptionStrings(options, "--reach")); err != nil {
		return err
	}
	if params.RemoveReach, err = urAdminRoleReachOf(urOptionStrings(options, "--no-reach")); err != nil {
		return err
	}
	if _, err := params.Change(); err != nil {
		return err
	}
	// a caller with no terminal is refused before anything is planned, as ur acl push's is
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: ur admin roles needs a person on a terminal: %w", errUrNoTty, err)
	}
	tty.Close()
	plan := &sidecar.TeamRolePlanAnswer{}
	if err := cli.callDaemon(ctx, urMethodAdminRolesPlan, params, false, plan); err != nil {
		return err
	}
	if len(plan.NeedMembers) != 0 {
		// a directory read from another network would put its people's ids in this one's role
		directory, err := cli.adminNetwork(ctx, params.Network, true)
		if err != nil {
			return fmt.Errorf("nothing saved: %w", err)
		}
		params.Network = directory.networkId.String()
		if params.Members, err = cli.aclMemberProposals(ctx, directory, plan.NeedMembers); err != nil {
			return err
		}
		plan = &sidecar.TeamRolePlanAnswer{}
		if err := cli.callDaemon(ctx, urMethodAdminRolesPlan, params, false, plan); err != nil {
			return err
		}
	}
	if plan.Digest == "" || plan.Rules == nil {
		return errors.New("the daemon returned no complete preview of the role")
	}
	question := ""
	switch {
	case params.Remove && plan.Previous != nil:
		cli.printAdminRole(plan.Previous, plan.AddressMoves)
		addresses := "its devices keep their addresses"
		if plan.AddressMoves != nil && plan.AddressMoves.State != sidecar.TeamAddressMovesWaiting {
			addresses = "its devices keep their addresses, but for one with another role of the team's own, which moves to that one's range"
		}
		if plan.AddressMoves != nil && plan.AddressMoves.State == sidecar.TeamAddressMovesReady {
			// taking a role away turns moves on for the whole team too, while another role is left
			cli.printf("%s\n", urAdminRoleMovesLine(plan.AddressMoves, true))
		}
		question = fmt.Sprintf("take the role %s away? Its people and servers lose what it reaches at once, and %s", params.Name, addresses)
	case !params.Remove && plan.Role != nil:
		cli.printAdminRole(plan.Role, plan.AddressMoves)
		if line := urAdminRoleMovesLine(plan.AddressMoves, true); line != "" {
			cli.printf("%s\n", line)
		}
		question = fmt.Sprintf("sign and save the role %s as the network's?", params.Name)
	default:
		return errors.New("the daemon returned no complete preview of the role")
	}
	cli.printAdminRoleRightsKept(plan.Previous, plan.Role)
	cli.printAclPlan(plan.Rules)
	if plan.FailedTestCount != 0 {
		return fmt.Errorf("nothing saved: %d of the team's own tests of its rules would fail", plan.FailedTestCount)
	}
	if plan.PreviewOnly {
		return errors.New("saving this change requires a writable config ref that supports signed exact-head commits")
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	params.Digest = plan.Digest
	reply := &sidecar.TeamRoleSaveAnswer{}
	if err := cli.callDaemon(ctx, urMethodAdminRolesSave, params, true, reply); err != nil {
		return err
	}
	cli.printf("saved, in force from the base at %d\n", reply.EntryVersion)
	return nil
}
