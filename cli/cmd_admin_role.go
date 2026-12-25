// ur admin members role and ur admin changes: a person's built-in role in a Team, and the changes that wait for another
// admin's signature (DESIGN.md §7.5, §7.9; DESIGN-UI TM6, TM7).
//
//	ur admin members role <member> <role>   gives a person a role. Among the admins' roles it takes as many admins as a
//	                                        change of the admins does, and waits for the others 3 days at the most
//	ur admin changes [list]                 what waits, what it does, who signed, and whether this computer's signature counts
//	ur admin changes sign <change>          signs one, by the digest of what was shown
//
// Each shows what it does and asks on /dev/tty. Whoever would be let in or get a role is named by the server's member
// list, which the person allows in the browser, and not by the access rules' own table. The daemon asks for the person's
// unlock where the network's log does, and refuses an agent's shell.

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var _ = registerUrAdminPart(&urAdminPart{
	word: "changes",
	usage: []string{
		"  ur admin changes [list] [--network=<name>]",
		"  ur admin changes sign <change> [--network=<name>] [--device]",
	},
	run: runUrAdminChanges,
})

const urTeamRoleMember = "member"

// A built-in role as a person types it: "Network admin", network-admin and network_admin.
func parseUrTeamRole(text string) (string, error) {
	role := strings.NewReplacer(" ", "_", "-", "_").Replace(strings.ToLower(strings.TrimSpace(text)))
	if sidecar.TeamAccessRoleOf(role) == bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED {
		return "", fmt.Errorf("no role is called %q. There are owner, admin, network-admin, it-admin, billing-admin, auditor and member", text)
	}
	return role, nil
}

// ur admin members role.
func runUrAdminMemberRole(ctx context.Context, cli *urCli, options docopt.Opts) error {
	role, err := parseUrTeamRole(urOptionString(options, "<role>"))
	if err != nil {
		return err
	}
	memberId, email, err := urTeamMemberOf(urOptionString(options, "<member>"))
	if err != nil {
		return err
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: a change of somebody's role needs a person on a terminal: %w", errUrNoTty, err)
	}
	tty.Close()
	network := urOptionString(options, "--network")
	access, err := cli.teamAccess(ctx, network)
	if err != nil {
		return err
	}
	gains := role != urTeamRoleMember
	addresses := map[sidecar.Id]string{}
	if email != "" || gains {
		emails, ids := []string{}, []sidecar.Id{}
		if email != "" {
			emails = append(emails, email)
		} else {
			ids = append(ids, memberId)
		}
		people, err := cli.readTeamPeople(ctx, options, emails, ids)
		if err != nil {
			return err
		}
		if addresses = people.addresses; email != "" {
			memberId = people.memberIds[0]
		}
	}
	params := &sidecar.DaemonTeamRoleParams{Network: network, MemberId: memberId, Role: role}
	plan := &sidecar.SidecarRolePlan{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodTeamRolesPlan, params, false, plan); err != nil {
		return urTeamActError(err)
	}
	names := newUrTeamNames(access, nil)
	lines := []string{}
	for _, change := range plan.Roles {
		if change != nil {
			lines = append(lines, names.roleChangeLines(change, addresses)...)
		}
	}
	lines = append(lines, urTeamNeededLines(plan.Needed, plan.NeededBefore, plan.NeededAfter)...)
	if plan.Replaces != "" {
		lines = append(lines, "It takes the place of the change that waits now, "+plan.Replaces+".")
	}
	for _, line := range lines {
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
	if err := cli.callDaemonUnlocking(ctx, sidecar.DaemonMethodTeamRolesChange, params, reply); err != nil {
		return urTeamActError(err)
	}
	return cli.printTeamActReply(reply, plan.Needed)
}

// A role before and after, whom it's about, and their devices.
func (self *urTeamNames) roleChangeLines(change *sidecar.TeamAccessRoleChange, addresses map[sidecar.Id]string) []string {
	lines := []string{fmt.Sprintf("%s: %s now, %s then", self.asked(change.MemberId, addresses, urTeamRoleGains(change)), urTeamRoleText(change.Before), urTeamRoleText(change.After))}
	if devices := self.devicesOf(change.MemberId); len(devices) != 0 {
		lines = append(lines, "    devices: "+strings.Join(devices, ", "))
	}
	return lines
}

func urTeamRoleGains(change *sidecar.TeamAccessRoleChange) bool {
	return change.After != "" && change.After != urTeamRoleMember
}

// The names of a person's devices, in the order team.access has them.
func (self *urTeamNames) devicesOf(memberId sidecar.Id) []string {
	texts := []string{}
	for _, device := range self.deviceList {
		if device.MemberId != nil && *device.MemberId == memberId {
			name := device.Name
			if name == "" {
				name = device.SidecarId.String()
			}
			texts = append(texts, name)
		}
	}
	return texts
}

// How many admins sign, and how many from then on where that changes.
func urTeamNeededLines(needed int, neededBefore int, neededAfter int) []string {
	lines := []string{}
	if 1 < needed {
		lines = append(lines, fmt.Sprintf("%d admins must sign, you among them, within 3 days. Nothing changes until they have.", needed))
	}
	if neededAfter != 0 && neededAfter != neededBefore {
		lines = append(lines, fmt.Sprintf("From then on a change of the admins takes %d of them, %d now.", neededAfter, neededBefore))
	}
	return lines
}

// What signing did.
func (self *urCli) printTeamActReply(reply *sidecar.DaemonTeamRoleReply, needed int) error {
	switch {
	case reply.Refusal != nil:
		return urDeviceRefusalError(reply.Refusal)
	case reply.Pending:
		self.printf("Signed. The network's answer was lost, so the same signature is sent again until it lands.\n")
	case reply.ProposalId != "":
		self.printf("Signed. It takes effect once %d admins have signed it, within 3 days. It waits as %s: ur admin changes\n", needed, reply.ProposalId)
	default:
		self.printf("Signed. In force from %d.\n", reply.Position)
	}
	return nil
}

// The core's refusals that need other words here than its own.
func urTeamActError(err error) error {
	if err == nil {
		return nil
	}
	for _, known := range []struct {
		err  error
		text string
	}{
		{err: sidecar.ErrSidecarApprovalAuthority, text: "this computer's signature doesn't count for it: another Owner's or Admin's does, and nobody changes their own role"},
		{err: sidecar.ErrSidecarApprovalChanged, text: "something changed meanwhile, so nothing was signed. Run it again to see it"},
		{err: sidecar.ErrSidecarRoleMember, text: "no such person in this network"},
		{err: sidecar.ErrSidecarRoleSame, text: "nothing to change: it's so already"},
	} {
		if strings.Contains(err.Error(), known.err.Error()) {
			return errors.New(known.text)
		}
	}
	return err
}

// ur admin changes.
func runUrAdminChanges(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	if urOptionBool(options, "sign") {
		return runUrAdminChangeSign(ctx, cli, options, network)
	}
	access, err := cli.teamAccess(ctx, network)
	if err != nil {
		return err
	}
	if len(access.Proposals) == 0 {
		cli.printf("No change waits for a signature.\n")
		return nil
	}
	names := newUrTeamNames(access, nil)
	for _, proposal := range access.Proposals {
		if proposal == nil {
			continue
		}
		lines := append([]string{proposal.ProposalId}, names.proposalLines(proposal, nil, false)...)
		switch {
		case proposal.Signed:
			lines = append(lines, "you signed it")
		case proposal.MaySign:
			lines = append(lines, "to sign it: ur admin changes sign "+proposal.ProposalId)
		}
		for i, line := range lines {
			if i != 0 {
				line = "  " + line
			}
			cli.printf("%s\n", sidecar.ApprovalPrintable(line))
		}
	}
	return nil
}

// Signs the waiting change that <change> names.
func runUrAdminChangeSign(ctx context.Context, cli *urCli, options docopt.Opts, network string) error {
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: signing a change needs a person on a terminal: %w", errUrNoTty, err)
	}
	tty.Close()
	access, err := cli.teamAccess(ctx, network)
	if err != nil {
		return err
	}
	proposalId := strings.ToLower(urOptionString(options, "<change>"))
	i := slices.IndexFunc(access.Proposals, func(proposal *sidecar.TeamAccessProposal) bool {
		return proposal != nil && proposal.ProposalId == proposalId
	})
	if i < 0 {
		return errors.New("no such change waits. ur admin changes lists them")
	}
	proposal := access.Proposals[i]
	switch {
	case !proposal.Shown:
		return errors.New("this ur can't say what the change does, so it doesn't sign it. Update ur: ur update")
	case proposal.Signed:
		return errors.New("this computer signed it already")
	case proposal.Superseded:
		return errors.New("a later change of the admins waits: sign that one")
	case proposal.Locking:
		return errors.New("every admin would have to sign from then on, so none could be removed again: it isn't signed")
	case !proposal.MaySign:
		return errors.New("this computer's signature doesn't count for it: another Owner's or Admin's does")
	}
	people, err := cli.readTeamPeople(ctx, options, nil, urTeamProposalGains(proposal))
	if err != nil {
		return err
	}
	for _, line := range newUrTeamNames(access, nil).proposalLines(proposal, people.addresses, true) {
		cli.printf("%s\n", sidecar.ApprovalPrintable(line))
	}
	if proposal.Completes {
		cli.printf("Your signature puts it into effect.\n")
	}
	confirmed, err := confirmOnTty(cli, "sign this?")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing signed\n")
		return nil
	}
	params := &sidecar.DaemonTeamChangeSignParams{Network: network, ProposalId: proposal.ProposalId, Digest: proposal.Digest}
	reply := &sidecar.DaemonTeamRoleReply{}
	if err := cli.callDaemonUnlocking(ctx, sidecar.DaemonMethodTeamChangesSign, params, reply); err != nil {
		return urTeamActError(err)
	}
	return cli.printTeamActReply(reply, proposal.Needed)
}

// Whom a waiting change lets in or gives a role.
func urTeamProposalGains(proposal *sidecar.TeamAccessProposal) []sidecar.Id {
	ids := []sidecar.Id{}
	for _, change := range proposal.Roles {
		if change != nil && urTeamRoleGains(change) {
			ids = append(ids, change.MemberId)
		}
	}
	if proposal.MemberId != nil && (proposal.Change == sidecar.TeamAccessChangeMemberAdmit || proposal.Change == sidecar.TeamAccessChangeDeviceAdmit) {
		ids = append(ids, *proposal.MemberId)
	}
	return ids
}

// What a waiting change does, who signed it and when it ends. asked is before a signature, where whoever gains is named
// by addresses alone; the list names people as the rules do, with their member ids.
func (self *urTeamNames) proposalLines(proposal *sidecar.TeamAccessProposal, addresses map[sidecar.Id]string, asked bool) []string {
	who := "somebody"
	if proposal.MemberId != nil {
		who = self.asked(*proposal.MemberId, addresses, asked && slices.Contains(urTeamProposalGains(proposal), *proposal.MemberId))
	}
	device := "a device"
	if proposal.SidecarId != nil {
		device = "device " + proposal.SidecarId.String()
		if held := self.devices[*proposal.SidecarId]; held != nil && held.Name != "" {
			device = "device " + held.Name + " (" + proposal.SidecarId.String() + ")"
		}
	}
	lines := []string{}
	switch proposal.Change {
	case sidecar.TeamAccessChangeRoles:
		for _, change := range proposal.Roles {
			if change == nil {
				continue
			}
			if asked {
				lines = append(lines, self.roleChangeLines(change, addresses)...)
			} else {
				lines = append(lines, fmt.Sprintf("%s: %s now, %s then", self.asked(change.MemberId, nil, false), urTeamRoleText(change.Before), urTeamRoleText(change.After)))
			}
		}
	case sidecar.TeamAccessChangeMemberAdmit:
		lines = append(lines, fmt.Sprintf("lets in %s, as %s", who, urTeamRoleText(proposal.Role)))
	case sidecar.TeamAccessChangeMemberRemove:
		lines = append(lines, "removes "+who)
	case sidecar.TeamAccessChangeDeviceAdmit:
		if len(proposal.Tags) != 0 {
			who += ", as " + strings.Join(proposal.Tags, ", ")
		}
		lines = append(lines, fmt.Sprintf("lets in %s of %s", device, who))
	case sidecar.TeamAccessChangeDeviceRevoke:
		if lines = append(lines, "removes "+device); proposal.Compromised {
			lines = append(lines, "because it may be in somebody else's hands: what it signed is set aside too")
		}
	case sidecar.TeamAccessChangeSuspend:
		lines = append(lines, "suspends "+device)
	case sidecar.TeamAccessChangeUnsuspend:
		lines = append(lines, "ends the suspension of "+device)
	default:
		lines = append(lines, "a change that this ur can't show: update ur to read it")
	}
	if proposal.NeededAfter != 0 && proposal.NeededAfter != proposal.NeededBefore {
		lines = append(lines, urTeamNeededLines(0, proposal.NeededBefore, proposal.NeededAfter)...)
	}
	signers := []string{}
	for _, signer := range proposal.Signers {
		switch {
		case signer == nil:
		case signer.Recovery:
			signers = append(signers, "a recovery key")
		case signer.MemberId != nil:
			signers = append(signers, self.member(*signer.MemberId))
		case signer.SidecarId != nil:
			signers = append(signers, "device "+signer.SidecarId.String())
		}
	}
	line := fmt.Sprintf("%d of %d signatures", proposal.Counted, proposal.Needed)
	if len(signers) != 0 {
		line += ", by " + strings.Join(signers, ", ")
	}
	lines = append(lines, line+". It ends "+urAclTimeText(proposal.NotAfterMs))
	if proposal.Window {
		lines = append(lines, "A recovery key began it, so it also waits for the time in which the others can stop it")
	}
	return lines
}
