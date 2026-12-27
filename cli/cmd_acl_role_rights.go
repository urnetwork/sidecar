// ur acl role rights (DESIGN.md §7.5; owner decision 1290): what the people of a Team's own role may manage in the Team,
// and who of them holds it. It is a statement of the Team's Owners and Admins in the network's log, never a part of the
// access rules, so nobody who may edit the rules can give themselves a right. As many admins sign it as sign a change of
// the admins, an Owner among them where it gives or takes billing; with more than one it waits, at most 3 days.
//
//	ur acl role rights <role>                                    what it gives, and who holds it
//	ur acl role rights <role> --right=<right>... --member=<who>...
//	                                                             the statement, whole: an option that isn't there keeps that
//	                                                             half as it is, and "read" comes with every other right
//	ur acl role rights <role> --none                             takes all of them from everybody
//
// A person is named by address or member_id. The addresses in the question are the server's member list's, which the person
// allows in the browser (team_people.go), and never the rules' own. It shows for each person their member id, role,
// devices, and what they gain and lose. The daemon refuses an agent's shell, and asks for the person's unlock where
// the network's log does.

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The role's rights as --right names them, "read" with every other; the ones it has where the option isn't there.
func urAclRightNames(options docopt.Opts, now []string) ([]string, error) {
	texts, given := urAclList(options, "--right")
	if !given {
		return now, nil
	}
	if len(texts) == 0 {
		return nil, errors.New("to take every right: ur acl role rights <role> --none")
	}
	rights := sidecar.MemberRightRead
	for _, text := range texts {
		right, err := sidecar.ParseMemberRight(text)
		if err != nil {
			return nil, fmt.Errorf("no right is called %q. There are %s", text, strings.Join(sidecar.MemberRightsKnown.Names(), ", "))
		}
		rights |= right
	}
	return rights.Names(), nil
}

// ur acl role rights on role.
func runUrAclRoleRights(ctx context.Context, cli *urCli, access *sidecar.TeamAccess, role *sidecar.TeamAccessRole, options docopt.Opts) error {
	now := urAclRightsOf(access, role)
	if now == nil {
		now = &sidecar.TeamAccessRoleRights{RoleId: *role.RoleId}
	}
	members, membersGiven := urAclList(options, "--member")
	rights, err := urAclRightNames(options, now.Rights)
	if err != nil {
		return err
	}
	_, rightsGiven := urAclList(options, "--right")
	none := urOptionBool(options, "--none")
	switch {
	case none && (membersGiven || rightsGiven):
		return errors.New("--none stands alone")
	case !none && !membersGiven && !rightsGiven:
		cli.printAclRole(access, role)
		if len(access.MayGiveRights) != 0 {
			cli.printf("You may give: %s\n", strings.Join(access.MayGiveRights, ", "))
		} else {
			cli.printf("Only the team's Owners and Admins give rights.\n")
		}
		return nil
	}
	params := &sidecar.DaemonTeamRightsParams{Network: urOptionString(options, "--network"), RoleId: *role.RoleId}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: a change of a role's rights needs a person on a terminal: %w", errUrNoTty, err)
	}
	tty.Close()

	// the people as the statement says them, and those whom the server's list has to have: whoever gains something. The rest
	// of whoever held the rights may be gone from it
	emails, ids, others := []string{}, []sidecar.Id{}, slices.Clone(now.MemberIds)
	if !none {
		params.Rights, params.MemberIds = rights, slices.Clone(now.MemberIds)
		if membersGiven {
			params.MemberIds = nil
			for _, text := range members {
				memberId, email, err := urTeamMemberOf(text)
				switch {
				case err != nil:
					return err
				case email == "":
					params.MemberIds = append(params.MemberIds, memberId)
				case !slices.Contains(emails, email):
					emails = append(emails, email)
				}
			}
		}
		if len(params.Rights) == 0 || len(params.MemberIds)+len(emails) == 0 {
			return errors.New("name the rights and the people who hold them: --right=<right> --member=<member>. To take every right: --none")
		}
		more := slices.ContainsFunc(params.Rights, func(right string) bool { return !slices.Contains(now.Rights, right) })
		for _, memberId := range params.MemberIds {
			if more || !slices.Contains(now.MemberIds, memberId) {
				ids = append(ids, memberId)
			}
		}
	}
	people, err := cli.readTeamPeople(ctx, options, emails, ids, others)
	if err != nil {
		return err
	}
	params.Addresses = people.addresses
	params.MemberIds = append(params.MemberIds, people.memberIds...)
	slices.SortFunc(params.MemberIds, sidecar.Id.Cmp)
	params.MemberIds = slices.Compact(params.MemberIds)

	plan := &sidecar.SidecarRightsPlan{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodTeamRightsPlan, params, false, plan); err != nil {
		return urAclRightsError(err)
	}
	for _, line := range urAclRightsPlanLines(access, role, plan, params.Addresses) {
		cli.printf("%s\n", sidecar.ApprovalPrintable(line))
	}
	confirmed, err := confirmOnTty(cli, "sign this?")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	params.Digest = plan.Digest
	reply := &sidecar.DaemonTeamRoleReply{}
	if err := cli.callDaemonUnlocking(ctx, sidecar.DaemonMethodTeamRightsChange, params, reply); err != nil {
		return urAclRightsError(err)
	}
	return cli.printTeamActReply(reply, plan.Needed)
}

// What the statement changes, for the person who signs it.
func urAclRightsPlanLines(access *sidecar.TeamAccess, role *sidecar.TeamAccessRole, plan *sidecar.SidecarRightsPlan, addresses map[sidecar.Id]string) []string {
	names := newUrTeamNames(access, nil)
	lines := append([]string{"The role " + urAclRoleText(role) + ":"}, urTeamRightsLines(plan.Before, plan.After)...)
	for _, person := range plan.People {
		if person != nil {
			lines = append(lines, names.rightsChangeLines(person, addresses, true)...)
		}
	}
	lines = append(lines, urFollowedGroupLines(plan.FollowsGroup)...)
	lines = append(lines, urTeamNeededLines(plan.Needed, plan.NeedsOwner, 0, 0)...)
	if len(plan.Waiting) != 0 {
		lines = append(lines, "Another change of this role waits: "+strings.Join(plan.Waiting, ", ")+". The first that has its signatures ends the others.")
	}
	return lines
}

// A refusal of the core in words that say what to do.
func urAclRightsError(err error) error {
	if err == nil {
		return nil
	}
	for _, known := range []struct {
		err  error
		text string
	}{
		{err: sidecar.ErrSidecarRightsOff, text: "roles of your own are off in this team. An Owner or Admin turns them on: ur admin settings --feature=team_roles"},
		{err: sidecar.ErrSidecarRightsNotHeld, text: "nobody who could still sign has one of these rights: only an Owner gives billing"},
		{err: sidecar.ErrSidecarRightsNoDevice, text: "one of these people has no device in the team yet"},
		{err: sidecar.ErrSidecarRoleSame, text: "the role has these rights and people already"},
		{err: sidecar.ErrSidecarApprovalAuthority, text: "only the team's Owners and Admins give rights, nobody to themselves, and nobody a right that their own built-in role doesn't have"},
	} {
		if strings.Contains(err.Error(), known.err.Error()) {
			return errors.New(known.text)
		}
	}
	return urTeamActError(err)
}
