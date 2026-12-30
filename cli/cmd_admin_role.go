// ur admin members role and ur admin changes: a person's built-in role in a Team, and the changes that wait for another
// admin's signature (DESIGN.md §7.5, §7.9; DESIGN-UI TM6, TM7).
//
//	ur admin members role <member> <role>   gives a person a role. Among the admins' roles it takes as many admins as a
//	                                        change of the admins does, and waits for the others 3 days at the most. One
//	                                        that would lose the admin inbox's or the Team record's keys, or what was
//	                                        moved into a repo, is held, unless --lose-inboxes says to lose them. One
//	                                        that takes a paid seat is refused while the Team has none free
//	ur admin changes [list]                 what waits, what it does, who signed, and whether this computer's signature counts
//	ur admin changes sign <change>          signs one, by the digest of what was shown
//
// Each shows what it does and asks on /dev/tty. The people of a change are named by the server's member list, which the
// person allows in the browser, and not by the access rules' own table; it goes to the core with whoever gains by it, who
// refuses where the two differ. Only a role taken away from a member_id that the person typed needs no list. The daemon asks for the person's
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

// A role change nothing was done for: a line of the plan says what to do first.
var errUrMemberRoleInboxHeld = errors.New("nothing changed: the admin inbox or the Team's record would lose its keys with the role, or a repo what was moved into it, as a line above says; do what it says and run this again, or change the role all the same with --lose-inboxes")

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
	var addresses map[sidecar.Id]string
	if email != "" || gains {
		emails, ids := []string{}, []sidecar.Id{}
		if email != "" {
			emails = append(emails, email)
		} else {
			ids = append(ids, memberId)
		}
		people, err := cli.readTeamPeople(ctx, options, emails, ids, nil)
		if err != nil {
			return err
		}
		if addresses = people.addresses; email != "" {
			memberId = people.memberIds[0]
		}
	}
	params := &sidecar.DaemonTeamRoleParams{Network: network, MemberId: memberId, Role: role}
	if address, shown := addresses[memberId]; shown {
		params.Address = &address
	}
	plan := &sidecar.SidecarRolePlan{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodTeamRolesPlan, params, false, plan); err != nil {
		return urTeamActError(err)
	}
	if plan.Seats != nil {
		return urTeamSeatsError(plan.Seats)
	}
	names := newUrTeamNames(access, nil)
	lines := []string{}
	for _, change := range plan.Roles {
		if change != nil {
			lines = append(lines, names.roleChangeLines(change, addresses)...)
		}
	}
	lines = append(lines, urFollowedGroupLines(plan.FollowsGroup)...)
	lines = append(lines, urTeamNeededLines(plan.Needed, plan.NeedsOwner, plan.NeededBefore, plan.NeededAfter)...)
	if plan.Replaces != "" {
		lines = append(lines, "It takes the place of the change that waits now, "+plan.Replaces+".")
	}
	for _, inbox := range plan.Inboxes {
		if inbox != nil {
			lines = append(lines, inbox.Notice)
		}
	}
	for _, line := range lines {
		cli.printf("%s\n", sidecar.ApprovalPrintable(line))
	}
	question := "sign this?"
	if slices.ContainsFunc(plan.Inboxes, func(inbox *sidecar.InboxKeysAnswer) bool { return inbox != nil && inbox.Holds }) {
		if !urOptionBool(options, "--lose-inboxes") {
			return errUrMemberRoleInboxHeld
		}
		params.LoseInboxes = true
		question = "change the role and lose what the admin inbox holds?"
		if urHeldForMore(plan.Inboxes) {
			question = "change the role and lose what the lines above name?"
		}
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
	reply := &sidecar.DaemonTeamRoleReply{}
	if err := cli.callDaemonUnlocking(ctx, sidecar.DaemonMethodTeamRolesChange, params, reply); err != nil {
		return urTeamActError(err)
	}
	return cli.printTeamActReply(reply, plan.Needed)
}

// A role before and after, whom it's about, and their devices.
func (self *urTeamNames) roleChangeLines(change *sidecar.TeamAccessRoleChange, addresses map[sidecar.Id]string) []string {
	lines := []string{fmt.Sprintf("%s: %s now, %s then", self.asked(change.MemberId, addresses), urTeamRoleText(change.Before), urTeamRoleText(change.After))}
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

// What each right lets somebody do, after "may".
var urTeamRightTexts = map[string]string{
	"read":    "see the team's settings, devices and audit list",
	"policy":  "change the access rules, groups, tags, roles and DNS",
	"devices": "let devices in and remove them",
	"people":  "invite people as Members, and remove people who manage nothing",
	"keys":    "make and end the team's auth keys, API keys and OAuth clients",
	"billing": "see and change the plan, seats and payment",
}

func urTeamRightText(right string) string {
	if text := urTeamRightTexts[right]; text != "" {
		return text + " (" + right + ")"
	}
	// a newer daemon's
	return right
}

// A role's rights after a change, + before one that is new, and - before each that goes.
func urTeamRightsLines(before []string, after []string) []string {
	lines := []string{}
	for _, right := range after {
		mark := " "
		if !slices.Contains(before, right) {
			mark = "+"
		}
		lines = append(lines, "  "+mark+" may "+urTeamRightText(right))
	}
	for _, right := range before {
		if !slices.Contains(after, right) {
			lines = append(lines, "  - may "+urTeamRightText(right))
		}
	}
	return lines
}

// What one person gains and loses by a role's rights, with their built-in role and devices. asked as proposalLines has it.
func (self *urTeamNames) rightsChangeLines(change *sidecar.TeamAccessRightsChange, addresses map[sidecar.Id]string, asked bool) []string {
	lines := []string{fmt.Sprintf("%s: %s", self.asked(change.MemberId, addresses), urTeamRoleText(self.builtIn[change.MemberId]))}
	if devices := self.devicesOf(change.MemberId); asked && len(devices) != 0 {
		lines = append(lines, "    devices: "+strings.Join(devices, ", "))
	}
	if len(change.Gains) != 0 {
		lines = append(lines, "    gains: "+strings.Join(change.Gains, ", "))
	}
	if len(change.Loses) != 0 {
		lines = append(lines, "    loses: "+strings.Join(change.Loses, ", "))
	}
	return lines
}

// How many admins sign, and how many from then on where that changes.
func urTeamNeededLines(needed int, needsOwner bool, neededBefore int, neededAfter int) []string {
	lines := []string{}
	if needsOwner {
		lines = append(lines, "An Owner must sign it too, and your signature is no Owner's.")
	}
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

// A change of roles that takes a paid seat where the Team has none free: nobody is asked, and nothing is signed.
func urTeamSeatsError(seats *sidecar.TeamSeatsAnswer) error {
	return fmt.Errorf("nothing changed: %s", sidecar.ApprovalPrintable(seats.Notice))
}

// What an Owner or Admin does whose computer somebody else let in: until they agreed to it, it signs nothing for them.
const urTeamUnconfirmed = ". If somebody else let this computer in and you haven't agreed to it yet, do that first on another device of yours: ur approve lists it there"

// The core's refusals that need other words here than its own.
func urTeamActError(err error) error {
	if err == nil {
		return nil
	}
	for _, known := range []struct {
		err  error
		text string
	}{
		{err: sidecar.ErrSidecarApprovalAuthority, text: "this computer's signature doesn't count for it: another Owner's or Admin's does, an Owner's where the change is of an Owner or of billing, and nobody changes their own role" + urTeamUnconfirmed},
		{err: sidecar.ErrSidecarApprovalChanged, text: "something changed meanwhile, so nothing was signed. Run it again to see it"},
		{err: sidecar.ErrSidecarAddressDiffers, text: "the access rules and the team's member list name different people for this address, so nothing was signed. Look at who edits the rules"},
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
		does, said := names.proposalLines(proposal, nil, false)
		lines := append([]string{proposal.ProposalId}, does...)
		switch {
		case proposal.Signed:
			lines = append(lines, "you signed it")
		case !proposal.MaySign || !said:
		case proposal.Seats != nil:
			lines = append(lines, proposal.Seats.Notice)
		case slices.Contains(urTeamSignedHere, proposal.Change):
			lines = append(lines, "to sign it: ur admin changes sign "+proposal.ProposalId)
		case proposal.Change == sidecar.TeamAccessChangeDeviceRevoke:
			lines = append(lines, "to sign it: ur approve "+proposal.ProposalId)
		case proposal.Change == sidecar.TeamAccessChangeDeviceAdmit:
			lines = append(lines, "to answer it: ur approve")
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

// The changes that ur admin changes sign takes, as the core's CosignTeamProposal does. A device's goes by ur approve.
var urTeamSignedHere = []string{sidecar.TeamAccessChangeRoles, sidecar.TeamAccessChangeMemberAdmit, sidecar.TeamAccessChangeMemberRemove, sidecar.TeamAccessChangeRoleRights,
	sidecar.TeamAccessChangeRoleFollow, sidecar.TeamAccessChangeRecoveryCode, sidecar.TeamAccessChangeEnclaveAdmit}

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
	names := newUrTeamNames(access, nil)
	// Shown is that the core has words for it. This ur has to have them too: the daemon may be the newer of the two
	if _, said := names.proposalLines(proposal, nil, true); !proposal.Shown || !said {
		return errors.New("this ur can't say what the change does, so it doesn't sign it. Update ur: ur update")
	}
	switch {
	case proposal.Signed:
		return errors.New("this computer signed it already")
	case proposal.Superseded:
		return errors.New("a later change of the admins waits: sign that one")
	case proposal.Locking:
		return errors.New("every admin would have to sign from then on, so none could be removed again: it isn't signed")
	case proposal.NoDevice:
		return errors.New("somebody who gets more by it has no device of their own in the team yet, so it isn't signed")
	case !slices.Contains(urTeamSignedHere, proposal.Change):
		return errors.New("a change of a device is signed by ur approve, which lists what waits")
	case proposal.OwnerFirst:
		return errors.New("an Owner has to sign it first")
	case !proposal.MaySign:
		return errors.New("this computer's signature doesn't count for it: another Owner's or Admin's does, an Owner's where the change is of an Owner or of billing" + urTeamUnconfirmed)
	}
	if proposal.Seats != nil {
		return urTeamSeatsError(proposal.Seats)
	}
	// everybody whom the question names goes by the server's list: whoever loses something and whoever signed too, since
	// one person who edits the rules could make a removal of the Owner read as that of somebody who left
	people, err := cli.readTeamPeople(ctx, options, nil, urTeamProposalGains(proposal), urTeamProposalPeople(proposal))
	if err != nil {
		return err
	}
	lines, _ := names.proposalLines(proposal, people.addresses, true)
	if proposal.Change == sidecar.TeamAccessChangeRoleFollow && proposal.Follows {
		// whom it takes the role from at once stands in no statement: the provider's groups say it
		read, err := (&urDirectoryRolesActor{cli: cli, network: network}).DirectoryRoles(ctx)
		if err != nil {
			return fmt.Errorf("the groups at the sign-in provider couldn't be read, so nobody can say who loses the role by it, and it isn't signed: %w", err)
		}
		lines = append(lines, urGroupRolesLosingLines(read.Losing(read.RoleOf(proposal.RoleId, proposal.Role), proposal.FollowGroup))...)
		if slices.ContainsFunc(read.Groups, func(group *sidecar.DirectoryRoleGroup) bool {
			return group.Group == proposal.FollowGroup && group.Source == sidecar.DirectoryGroupSignIn
		}) {
			lines = append(lines, urGroupBySignInLine)
		}
	}
	for _, line := range lines {
		cli.printf("%s\n", sidecar.ApprovalPrintable(line))
	}
	switch {
	case proposal.Completes:
		cli.printf("Your signature puts it into effect.\n")
	case proposal.NeedsOwner:
		cli.printf("An Owner still has to sign it.\n")
	}
	confirmed, err := confirmOnTty(cli, "sign this?")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing signed\n")
		return nil
	}
	params := &sidecar.DaemonTeamChangeSignParams{Network: network, ProposalId: proposal.ProposalId, Addresses: people.addresses, Digest: proposal.Digest}
	reply := &sidecar.DaemonTeamRoleReply{}
	if err := cli.callDaemonUnlocking(ctx, sidecar.DaemonMethodTeamChangesSign, params, reply); err != nil {
		return urTeamActError(err)
	}
	return cli.printTeamActReply(reply, proposal.Needed)
}

// The role that a member's admission changes, which a member gets another one by, maybe a lesser one; nil for any other
// change, and for the admission of somebody who is no member yet.
func urTeamMemberRoleChange(proposal *sidecar.TeamAccessProposal) *sidecar.TeamAccessRoleChange {
	if proposal.Change != sidecar.TeamAccessChangeMemberAdmit || proposal.MemberId == nil || proposal.RoleBefore == "" {
		return nil
	}
	return &sidecar.TeamAccessRoleChange{MemberId: *proposal.MemberId, Before: proposal.RoleBefore, After: proposal.Role}
}

// Whom a waiting change lets in or gives a role.
func urTeamProposalGains(proposal *sidecar.TeamAccessProposal) []sidecar.Id {
	// the core's own, whose addresses the signature has to carry, and whoever this ur sees gain
	ids := slices.Clone(proposal.Gaining)
	for _, change := range proposal.Roles {
		if change != nil && urTeamRoleGains(change) {
			ids = append(ids, change.MemberId)
		}
	}
	for _, change := range proposal.People {
		if change != nil && len(change.Gains) != 0 {
			ids = append(ids, change.MemberId)
		}
	}
	if change := urTeamMemberRoleChange(proposal); change != nil {
		if urTeamRoleGains(change) {
			ids = append(ids, change.MemberId)
		}
	} else if proposal.MemberId != nil && (proposal.Change == sidecar.TeamAccessChangeMemberAdmit || proposal.Change == sidecar.TeamAccessChangeDeviceAdmit ||
		proposal.Change == sidecar.TeamAccessChangeEnclaveAdmit) {
		ids = append(ids, *proposal.MemberId)
	}
	slices.SortFunc(ids, sidecar.Id.Cmp)
	return slices.Compact(ids)
}

// Everybody whom a waiting change is about, and whoever signed it.
func urTeamProposalPeople(proposal *sidecar.TeamAccessProposal) []sidecar.Id {
	ids := []sidecar.Id{}
	for _, change := range proposal.Roles {
		if change != nil {
			ids = append(ids, change.MemberId)
		}
	}
	for _, change := range proposal.People {
		if change != nil {
			ids = append(ids, change.MemberId)
		}
	}
	if proposal.MemberId != nil {
		ids = append(ids, *proposal.MemberId)
	}
	for _, signer := range proposal.Signers {
		if signer != nil && signer.MemberId != nil {
			ids = append(ids, *signer.MemberId)
		}
	}
	return ids
}

// What a waiting change does, who signed it and when it ends, people named as asked names them. asked is before a
// signature, where their devices stand too. False where this ur has no words for the change, which nobody signs then.
func (self *urTeamNames) proposalLines(proposal *sidecar.TeamAccessProposal, addresses map[sidecar.Id]string, asked bool) ([]string, bool) {
	who := "somebody"
	if proposal.MemberId != nil {
		who = self.asked(*proposal.MemberId, addresses)
	}
	device := "a device"
	if proposal.SidecarId != nil {
		device = "device " + proposal.SidecarId.String()
		if held := self.devices[*proposal.SidecarId]; held != nil && held.Name != "" {
			device = "device " + held.Name + " (" + proposal.SidecarId.String() + ")"
		}
	}
	lines, said := []string{}, true
	addRole := func(change *sidecar.TeamAccessRoleChange) {
		if asked {
			lines = append(lines, self.roleChangeLines(change, addresses)...)
		} else {
			lines = append(lines, fmt.Sprintf("%s: %s now, %s then", self.asked(change.MemberId, nil), urTeamRoleText(change.Before), urTeamRoleText(change.After)))
		}
	}
	switch proposal.Change {
	case sidecar.TeamAccessChangeRoles:
		for _, change := range proposal.Roles {
			if change != nil {
				addRole(change)
			}
		}
	case sidecar.TeamAccessChangeMemberAdmit:
		if change := urTeamMemberRoleChange(proposal); change != nil {
			addRole(change)
		} else {
			lines = append(lines, fmt.Sprintf("lets in %s, as %s", who, urTeamRoleText(proposal.Role)))
		}
	case sidecar.TeamAccessChangeRoleRights:
		role := "one of the team's roles"
		if proposal.RoleId != nil {
			role = "the role " + self.ownRole(*proposal.RoleId)
		}
		lines = append(lines, "changes what people may manage in the team by "+role)
		lines = append(lines, urTeamRightsLines(proposal.RightsBefore, proposal.RightsAfter)...)
		for _, change := range proposal.People {
			if change != nil {
				lines = append(lines, self.rightsChangeLines(change, addresses, asked)...)
			}
		}
	case sidecar.TeamAccessChangeRoleFollow:
		role := urTeamRoleText(proposal.Role)
		if proposal.RoleId != nil {
			role = self.ownRole(*proposal.RoleId)
		}
		if proposal.Follows {
			lines = append(lines, "lets the role "+role+" follow the group "+proposal.FollowGroup+" at your sign-in provider",
				"whoever leaves the group there loses the role, with no question. Nobody gets it without one")
		} else {
			lines = append(lines, "lets the role "+role+" follow no group at your sign-in provider any more. Whoever has it keeps it")
		}
	case sidecar.TeamAccessChangeMemberRemove:
		lines = append(lines, "removes "+who)
	case sidecar.TeamAccessChangeDeviceAdmit:
		if len(proposal.Tags) != 0 {
			who += ", as " + strings.Join(proposal.Tags, ", ")
		}
		lines = append(lines, fmt.Sprintf("lets in %s of %s", device, who))
	case sidecar.TeamAccessChangeEnclaveAdmit:
		if proposal.Enclave == nil {
			// a daemon that doesn't say which
			return append(lines, "a change that this ur can't show: update ur to read it"), false
		}
		lines = append(lines, fmt.Sprintf("lets in %s, a cloud computer that agents of %s work on, until %s", device, who, urAclTimeText(proposal.Enclave.NotAfterMs)),
			"it reads and writes everything that their own devices do. It can't approve or let in anything")
		if asked {
			lines = append(lines, "its key: "+proposal.Enclave.IdentityKeySha256)
		}
	case sidecar.TeamAccessChangeDeviceRevoke:
		if lines = append(lines, "removes "+device); proposal.Compromised {
			lines = append(lines, "because it may be in somebody else's hands: what it signed is set aside too")
		}
	case sidecar.TeamAccessChangeRecoveryCode:
		code := "gives " + who + " a recovery code: they have none now"
		if proposal.Replaces {
			code = "gives " + who + " a new recovery code, and their old one stops working"
		}
		if lines = append(lines, code); proposal.Compromised {
			lines = append(lines, "because the old one may be in somebody else's hands")
		}
		lines = append(lines, "whoever has the code can let in their next device. Sign only if they told you themselves that they asked for it")
	case sidecar.TeamAccessChangeSuspend:
		lines = append(lines, "suspends "+device)
	case sidecar.TeamAccessChangeUnsuspend:
		lines = append(lines, "ends the suspension of "+device)
	default:
		lines, said = append(lines, "a change that this ur can't show: update ur to read it"), false
	}
	for _, inbox := range proposal.Inboxes {
		if inbox != nil {
			// whoever proposed it was held for it, and went on all the same
			lines = append(lines, inbox.Notice)
		}
	}
	if proposal.NeededAfter != 0 && proposal.NeededAfter != proposal.NeededBefore {
		lines = append(lines, urTeamNeededLines(0, false, proposal.NeededBefore, proposal.NeededAfter)...)
	}
	signers := []string{}
	for _, signer := range proposal.Signers {
		switch {
		case signer == nil:
		case signer.Recovery:
			signers = append(signers, "a recovery key")
		case signer.MemberId != nil:
			signers = append(signers, self.asked(*signer.MemberId, addresses))
		case signer.SidecarId != nil:
			signers = append(signers, "device "+signer.SidecarId.String())
		}
	}
	line := fmt.Sprintf("%d of %d signatures", proposal.Counted, proposal.Needed)
	if !asked && proposal.NeedsOwner {
		line += ", an Owner's still to come"
	}
	if len(signers) != 0 {
		line += ", by " + strings.Join(signers, "; ")
	}
	lines = append(lines, line+". It ends "+urAclTimeText(proposal.NotAfterMs))
	switch {
	case proposal.Window && proposal.StopBy == sidecar.SidecarStopByOwner:
		line := "A recovery key began it, so it also waits for the time in which an Owner or another device of that person's can stop it"
		if proposal.Alone {
			line += ". Nobody else has to sign it"
		} else if proposal.Counted < proposal.Needed {
			line += ". The code alone doesn't let the device in: an admin or another Owner has to sign it too"
		}
		lines = append(lines, line)
	case proposal.Window:
		lines = append(lines, "A recovery key began it, so it also waits for the time in which the others can stop it")
	}
	return lines, said
}
