// ur admin group-roles: roles that follow a group at the company's sign-in provider (DESIGN.md §7.5, §7.6; DESIGN-UI TM8):
//
//	ur admin group-roles [list]                    the groups, the role each stands for, who waits for one and who still has one
//	ur admin group-roles follow <role> <group>     from then on the role follows the group: who leaves it loses the role
//	ur admin group-roles unfollow <role>           it follows none any more, and whoever has it keeps it
//	ur admin group-roles give <person>... | --all  gives the people named the role that their group stands for
//	ur admin group-roles take <person>             takes it from somebody who left the group, where that takes a person's word
//
// What the provider says comes through the server, so nobody gets a role by it alone: give names everybody with their
// member id and devices, and asks on /dev/tty. A change is one or more steps, each signed or saved by the daemon
// (directory_roles_run.go), which refuses an agent's shell and asks for the person's unlock where the network's log does.

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

var _ = registerUrAdminPart(&urAdminPart{
	word: "group-roles",
	usage: []string{
		"  ur admin group-roles [list] [--network=<name>]",
		"  ur admin group-roles follow <role> <group> [--network=<name>]",
		"  ur admin group-roles unfollow <role> [--network=<name>]",
		"  ur admin group-roles give (--all | <person>...) [--lose-inboxes] [--network=<name>]",
		"  ur admin group-roles take <person>... [--lose-inboxes] [--network=<name>]",
	},
	run: runUrAdminGroupRoles,
})

// The daemon as the maker of a change's steps.
type urDirectoryRolesActor struct {
	cli     *urCli
	network string
}

func (self *urDirectoryRolesActor) DirectoryRoles(ctx context.Context) (*sidecar.DirectoryRoles, error) {
	read := &sidecar.DirectoryRoles{}
	if err := self.cli.callDaemon(ctx, sidecar.DaemonMethodTeamDirectory, &sidecar.DaemonTeamAccessParams{Network: self.network}, false, read); err != nil {
		return nil, err
	}
	return read, nil
}

func (self *urDirectoryRolesActor) PlanDirectoryPolicy(ctx context.Context, editing *sidecar.AclPolicyEditing) (*sidecar.AclPolicyEditPlan, error) {
	plan := &sidecar.AclPolicyEditPlan{}
	if err := self.cli.callDaemon(ctx, sidecar.DaemonMethodTeamRulesPlan, &sidecar.DaemonTeamRulesParams{Network: self.network, Editing: editing}, false, plan); err != nil {
		return nil, err
	}
	return plan, nil
}

func (self *urDirectoryRolesActor) SaveDirectoryPolicy(ctx context.Context, editing *sidecar.AclPolicyEditing, digest string) error {
	params := &sidecar.DaemonTeamRulesParams{Network: self.network, Editing: editing, Digest: digest}
	return self.cli.callDaemon(ctx, sidecar.DaemonMethodTeamRulesSave, params, true, &sidecar.DaemonTeamRulesSaveReply{})
}

// One signed step by the daemon, under its own presence prompt.
func (self *urDirectoryRolesActor) sign(ctx context.Context, method string, params any) (*sidecar.DirectoryRolesStepSigned, error) {
	reply := &sidecar.DaemonTeamRoleReply{}
	if err := self.cli.callDaemonUnlocking(ctx, method, params, reply); err != nil {
		return nil, err
	}
	if reply.Refusal != nil {
		return nil, urDeviceRefusalError(reply.Refusal)
	}
	return &sidecar.DirectoryRolesStepSigned{Waits: reply.ProposalId != "", Pending: reply.Pending}, nil
}

func (self *urDirectoryRolesActor) followParams(step *sidecar.DirectoryRolesStep, digest string) *sidecar.DaemonTeamFollowParams {
	return &sidecar.DaemonTeamFollowParams{Network: self.network, RoleKey: step.RoleKey, Group: step.Group, Digest: digest}
}

func (self *urDirectoryRolesActor) PlanDirectoryFollow(ctx context.Context, step *sidecar.DirectoryRolesStep) (*sidecar.SidecarFollowPlan, error) {
	plan := &sidecar.SidecarFollowPlan{}
	if err := self.cli.callDaemon(ctx, sidecar.DaemonMethodTeamDirectoryFollowPlan, self.followParams(step, ""), false, plan); err != nil {
		return nil, err
	}
	return plan, nil
}

func (self *urDirectoryRolesActor) SignDirectoryFollow(ctx context.Context, step *sidecar.DirectoryRolesStep, digest string) (*sidecar.DirectoryRolesStepSigned, error) {
	return self.sign(ctx, sidecar.DaemonMethodTeamDirectoryFollow, self.followParams(step, digest))
}

func (self *urDirectoryRolesActor) rightsParams(step *sidecar.DirectoryRolesStep, digest string) *sidecar.DaemonTeamRightsParams {
	return &sidecar.DaemonTeamRightsParams{
		Network: self.network, RoleId: *step.RoleId, Rights: step.Rights, MemberIds: step.MemberIds, Addresses: step.Addresses, Digest: digest,
	}
}

func (self *urDirectoryRolesActor) PlanDirectoryRights(ctx context.Context, step *sidecar.DirectoryRolesStep) (*sidecar.SidecarRightsPlan, error) {
	plan := &sidecar.SidecarRightsPlan{}
	if err := self.cli.callDaemon(ctx, sidecar.DaemonMethodTeamRightsPlan, self.rightsParams(step, ""), false, plan); err != nil {
		return nil, err
	}
	return plan, nil
}

func (self *urDirectoryRolesActor) SignDirectoryRights(ctx context.Context, step *sidecar.DirectoryRolesStep, digest string) (*sidecar.DirectoryRolesStepSigned, error) {
	return self.sign(ctx, sidecar.DaemonMethodTeamRightsChange, self.rightsParams(step, digest))
}

func (self *urDirectoryRolesActor) roleParams(step *sidecar.DirectoryRolesStep, digest string) *sidecar.DaemonTeamRoleParams {
	params := &sidecar.DaemonTeamRoleParams{Network: self.network, MemberId: step.MemberIds[0], Role: step.Role, Digest: digest}
	if address, shown := step.Addresses[params.MemberId]; shown {
		params.Address = &address
	}
	return params
}

func (self *urDirectoryRolesActor) PlanDirectoryRole(ctx context.Context, step *sidecar.DirectoryRolesStep) (*sidecar.SidecarRolePlan, error) {
	plan := &sidecar.SidecarRolePlan{}
	if err := self.cli.callDaemon(ctx, sidecar.DaemonMethodTeamRolesPlan, self.roleParams(step, ""), false, plan); err != nil {
		return nil, err
	}
	return plan, nil
}

func (self *urDirectoryRolesActor) SignDirectoryRole(ctx context.Context, step *sidecar.DirectoryRolesStep, digest string, losesKeys bool) (*sidecar.DirectoryRolesStepSigned, error) {
	params := self.roleParams(step, digest)
	params.LoseInboxes = losesKeys
	return self.sign(ctx, sidecar.DaemonMethodTeamRolesChange, params)
}

// The refusals of a change that need words of their own here.
func urGroupRolesError(err error) error {
	if err == nil {
		return nil
	}
	for _, known := range []struct {
		err  error
		text string
	}{
		{err: sidecar.ErrDirectoryRolesMoved, text: "the groups or the roles changed meanwhile, so nothing more was signed. Look at them again: ur admin group-roles"},
		{err: sidecar.ErrDirectoryRolesDevice, text: "this computer can show the change and can't save the access rules. Make it on a computer whose storage takes the team's settings"},
		{err: sidecar.ErrDirectoryRolesTests, text: "a test of the access rules fails with this change. Change the test in a file, and save it by ur acl push"},
		{err: sidecar.ErrDirectoryRolesPolicy, text: "the access rules don't take this change. They may still name somebody who left the team: any change by ur acl asks whether they come out"},
	} {
		if strings.Contains(err.Error(), known.err.Error()) {
			return errors.New(known.text)
		}
	}
	return urAclRightsError(err)
}

// Why somebody who waits can't be given the role now, or who left still has it (DirectoryRolePerson.Reason).
var urGroupRoleReasonTexts = map[string]string{
	sidecar.DirectoryRoleNoDevice:   "none of their devices is let in, and this role takes one",
	sidecar.DirectoryRoleWaits:      "another change of this role or of the admins waits for signatures: ur admin changes",
	sidecar.DirectoryRoleSignatures: "without them the team would ask fewer signatures, so an Owner or Admin decides",
	sidecar.DirectoryRoleOwner:      "they are an Owner, whom no group changes",
	sidecar.DirectoryRoleOther:      "they have a built-in role that comes first, or another of their groups stands for one",
}

func urGroupRoleText(role *sidecar.DirectoryRole) string {
	if role.RoleId == nil {
		return urTeamRoleText(role.Name)
	}
	return role.Name
}

// The role of read by its key, in words.
func urGroupRoleNamed(read *sidecar.DirectoryRoles, key string) string {
	for _, role := range read.Roles {
		if role != nil && role.Key == key {
			return urGroupRoleText(role)
		}
	}
	return key
}

// The role that text names: an own role's id or name, or a built-in role's name.
func urGroupRoleOf(read *sidecar.DirectoryRoles, text string) (*sidecar.DirectoryRole, error) {
	id := strings.TrimPrefix(strings.ToLower(text), "role:")
	alike := []*sidecar.DirectoryRole{}
	for _, role := range read.Roles {
		switch {
		case role == nil:
		case role.RoleId != nil && sidecar.ToolIdNames(id, *role.RoleId):
			return role, nil
		case urAclLooksLike(urGroupRoleText(role), strings.ReplaceAll(text, "_", " ")):
			alike = append(alike, role)
		}
	}
	switch {
	case len(alike) == 1:
		return alike[0], nil
	case 1 < len(alike):
		return nil, fmt.Errorf("more than one role is called %s. Name it by its id, as ur acl role prints it", sidecar.ApprovalPrintable(text))
	case urAclLooksLike(text, "owner"):
		return nil, errors.New("nobody becomes an Owner by a group")
	}
	return nil, fmt.Errorf("no role %s that can follow a group: ur acl role lists the roles", sidecar.ApprovalPrintable(text))
}

// The group that text names, as the provider calls it or as the access rules write it.
func urProviderGroupOf(read *sidecar.DirectoryRoles, text string) (*sidecar.DirectoryRoleGroup, error) {
	alike := []*sidecar.DirectoryRoleGroup{}
	for _, group := range read.Groups {
		switch {
		case group == nil || group.Gone:
		case group.Group == text:
			return group, nil
		case strings.EqualFold(strings.TrimSpace(group.Name), strings.TrimSpace(text)):
			alike = append(alike, group)
		}
	}
	switch len(alike) {
	case 0:
		return nil, fmt.Errorf("the sign-in provider tells of no group %s: ur admin group-roles lists them", sidecar.ApprovalPrintable(text))
	case 1:
		return alike[0], nil
	}
	keys := []string{}
	for _, group := range alike {
		keys = append(keys, group.Group)
	}
	return nil, fmt.Errorf("more than one group is called %s. Name it as the access rules do: %s", sidecar.ApprovalPrintable(text), sidecar.ApprovalPrintable(strings.Join(keys, ", ")))
}

// The rows of people whom texts name, each by an address or a member_id. Every text has to name one at least.
func urGroupRolePeopleOf(people []*sidecar.DirectoryRolePerson, texts []string, none string) ([]*sidecar.DirectoryRolePerson, error) {
	named := []*sidecar.DirectoryRolePerson{}
	for _, text := range texts {
		memberId, email, err := urTeamMemberOf(text)
		if err != nil {
			return nil, err
		}
		found := false
		for _, person := range people {
			if person == nil || email == "" && person.MemberId != memberId || email != "" && !strings.EqualFold(person.Email, email) {
				continue
			}
			if found = true; !slices.Contains(named, person) {
				named = append(named, person)
			}
		}
		if !found {
			return nil, fmt.Errorf(none, sidecar.ApprovalPrintable(text))
		}
	}
	return named, nil
}

func urPeopleText(count int64) string {
	if count == 1 {
		return "1 person"
	}
	return fmt.Sprintf("%d people", count)
}

// ur admin group-roles list.
func (self *urCli) printGroupRoles(read *sidecar.DirectoryRoles) {
	line := func(format string, args ...any) {
		self.printf("%s\n", sidecar.ApprovalPrintable(fmt.Sprintf(format, args...)))
	}
	switch {
	case !read.Connected:
		line("This team has no sign-in provider, so there is no group that a role could follow. An Owner connects one: ur admin idp")
		return
	case !read.SyncOn:
		line("Directory sync is off, so a group is known only from people's own sign-ins, and a change counts from their next one.")
	}
	signed := map[string]bool{}
	for _, role := range read.Roles {
		if role != nil {
			signed[role.Key] = role.Signed
		}
	}
	line("Groups:")
	if len(read.Groups) == 0 {
		line("  none so far")
	}
	for _, group := range read.Groups {
		if group == nil {
			continue
		}
		text := "  " + group.Name
		if !group.Gone {
			text += ", " + urPeopleText(int64(group.PersonCount))
		}
		if 0 < group.OutsideCount {
			text += fmt.Sprintf(" and %d who aren't in the team", group.OutsideCount)
		}
		if group.RoleKey != "" {
			text += ": " + urGroupRoleNamed(read, group.RoleKey)
			if !signed[group.RoleKey] {
				text += " (not signed, so nobody loses the role by leaving: run follow again)"
			}
		}
		if group.Gone {
			text += " (the provider doesn't tell of this group any more)"
		}
		line("%s", text)
	}
	people := func(title string, people []*sidecar.DirectoryRolePerson) {
		if len(people) != 0 {
			line("%s", title)
		}
		for _, person := range people {
			if person == nil {
				continue
			}
			text := fmt.Sprintf("  %s, member %s: %s, by the group %s", person.Email, person.MemberId, urGroupRoleNamed(read, person.RoleKey), person.GroupName)
			if person.Reason != "" {
				reason := urGroupRoleReasonTexts[person.Reason]
				if reason == "" {
					reason = person.Reason
				}
				text += ". Not now: " + reason
			}
			if person.KeysUntilMillis != 0 {
				text += ". They lose it " + urGroupRoleKeysText(person.KeysUntilMillis)
			}
			line("%s", text)
		}
	}
	people("Waiting for the role of their group (ur admin group-roles give):", read.Waiting)
	people("Left the group and still have the role (ur admin group-roles take):", read.Leaving)
	if read.More {
		line("There are more groups or people than one read takes.")
	}
}

// What the person asks for, by what read says.
func urGroupRolesChangeOf(read *sidecar.DirectoryRoles, options docopt.Opts) (*sidecar.DirectoryRolesChange, error) {
	persons := urOptionStrings(options, "<person>")
	change := &sidecar.DirectoryRolesChange{}
	switch {
	case urOptionBool(options, "follow"), urOptionBool(options, "unfollow"):
		role, err := urGroupRoleOf(read, urOptionString(options, "<role>"))
		if err != nil {
			return nil, err
		}
		change.RoleKey = role.Key
		if change.Act = sidecar.DirectoryRolesUnfollow; urOptionBool(options, "unfollow") {
			if role.Group == "" {
				return nil, fmt.Errorf("the role %s follows no group", sidecar.ApprovalPrintable(urGroupRoleText(role)))
			}
			return change, nil
		}
		group, err := urProviderGroupOf(read, urOptionString(options, "<group>"))
		if err != nil {
			return nil, err
		}
		change.Act, change.Group = sidecar.DirectoryRolesFollow, group.Group
		return change, nil
	case urOptionBool(options, "give"):
		change.Act = sidecar.DirectoryRolesGive
		if urOptionBool(options, "--all") {
			for _, person := range read.Waiting {
				if person != nil && person.Reason == "" {
					change.People = append(change.People, person)
				}
			}
			if len(change.People) == 0 {
				return nil, errors.New("nobody waits whom you could give a role now: ur admin group-roles")
			}
			return change, nil
		}
		people, err := urGroupRolePeopleOf(read.Waiting, persons, "%s doesn't wait for the role of a group: ur admin group-roles lists who does")
		if err != nil {
			return nil, err
		}
		change.People = people
	default:
		change.Act = sidecar.DirectoryRolesTake
		people, err := urGroupRolePeopleOf(read.Leaving, persons, "%s has no role by a group that they left. To take another role: ur admin members role")
		if err != nil {
			return nil, err
		}
		change.People = people
	}
	for _, person := range change.People {
		if person.Reason != "" && (change.Act == sidecar.DirectoryRolesGive || person.Reason == sidecar.DirectoryRoleWaits) {
			return nil, fmt.Errorf("%s: %s", sidecar.ApprovalPrintable(person.Email), urGroupRoleReasonTexts[person.Reason])
		}
	}
	return change, nil
}

// Said before a role follows a group that no directory sync tells of.
const urGroupBySignInLine = "The group is known from sign-ins alone. A sign-in in which the provider names no groups counts as one of somebody who is in none, so they lose the role."

// Who loses a role as soon as it follows the group.
func urGroupRolesLosingLines(losing []*sidecar.DirectoryRolePerson) []string {
	lines := []string{}
	for _, person := range losing {
		if person.Reason != "" {
			lines = append(lines, fmt.Sprintf("  %s, member %s: left the group and keeps the role until somebody takes it from them: %s", person.Email, person.MemberId, urGroupRoleReasonTexts[person.Reason]))
			continue
		}
		loses := "loses the role at once"
		if person.KeysUntilMillis != 0 {
			loses = "loses the role " + urGroupRoleKeysText(person.KeysUntilMillis)
		}
		lines = append(lines, fmt.Sprintf("  - %s, member %s: left the group, and %s", person.Email, person.MemberId, loses))
	}
	return lines
}

// When somebody who left loses a role whose keys have to go to another device first.
func urGroupRoleKeysText(untilMillis int64) string {
	return "once a device that has the role's keys is on, and at the latest at " + time.UnixMilli(untilMillis).UTC().Format(time.RFC3339)
}

// Said before somebody is given, by hand, a role that follows a group.
func urFollowedGroupLines(group string) []string {
	if group == "" {
		return nil
	}
	return []string{"The role follows the group " + group + " at the sign-in provider. Whoever has left that group loses the role again, usually within minutes. An Admin, Billing admin or Auditor may keep it for up to a day. Put them into the group first, or end the following by ur admin group-roles unfollow."}
}

// What the change does, for the person who signs it.
func urGroupRolesPlanLines(read *sidecar.DirectoryRoles, names *urTeamNames, plan *sidecar.DirectoryRolesPlan) []string {
	lines := []string{}
	switch plan.Act {
	case sidecar.DirectoryRolesFollow:
		lines = append(lines, fmt.Sprintf("The role %s follows the group %s. Whoever leaves the group at the provider loses the role by themselves.", urGroupRoleText(plan.Role), plan.GroupName),
			"Whoever comes into the group waits until an Owner or Admin gives them the role by name.")
		if plan.Role.Manages {
			lines = append(lines, "People with this role manage the team, so one Owner's or Admin's device, or the directory sync's own key, may take it from somebody who left the group.")
		}
		if plan.BySignIn {
			lines = append(lines, urGroupBySignInLine)
		}
		lines = append(lines, urGroupRolesLosingLines(plan.Losing)...)
		if plan.LackCount != 0 {
			lines = append(lines, urPeopleText(int64(plan.LackCount))+" of the group without the role: ur admin group-roles give, afterwards")
		}
		if plan.BesideCount != 0 {
			lines = append(lines, urPeopleText(int64(plan.BesideCount))+" with the role and not in the group, who keep it")
		}
	case sidecar.DirectoryRolesUnfollow:
		lines = append(lines, fmt.Sprintf("The role %s stops following the group %s. Whoever has the role keeps it, also when they leave the group.", urGroupRoleText(plan.Role), plan.GroupName))
	default:
		mark := map[bool]string{true: "+", false: "-"}[plan.Act == sidecar.DirectoryRolesGive]
		for _, person := range plan.People {
			lines = append(lines, fmt.Sprintf("  %s %s, member %s: %s, by the group %s", mark, person.Email, person.MemberId, urGroupRoleNamed(read, person.RoleKey), person.GroupName))
			if devices := names.devicesOf(person.MemberId); len(devices) != 0 {
				lines = append(lines, "      devices: "+strings.Join(devices, ", "))
			}
		}
		if plan.LeftCount != 0 {
			lines = append(lines, urPeopleText(int64(plan.LeftCount))+" more after this change has its signatures: only one change of the admins waits at a time.")
		}
	}
	return append(lines, urTeamNeededLines(plan.Needed, plan.NeedsOwner, 0, 0)...)
}

func runUrAdminGroupRoles(ctx context.Context, cli *urCli, options docopt.Opts) error {
	actor := &urDirectoryRolesActor{cli: cli, network: urOptionString(options, "--network")}
	changes := slices.ContainsFunc([]string{"follow", "unfollow", "give", "take"}, func(word string) bool { return urOptionBool(options, word) })
	if changes {
		// a caller with no terminal is refused before anything is read or planned
		tty, err := cli.openTty()
		if err != nil {
			return fmt.Errorf("%w: a change of who has a role needs a person on a terminal: %w", errUrNoTty, err)
		}
		tty.Close()
	}
	read, err := actor.DirectoryRoles(ctx)
	if err != nil {
		return err
	}
	if !changes {
		cli.printGroupRoles(read)
		return nil
	}
	if !read.MayChange {
		return errors.New("only the team's Owners and Admins change who has a role by a group")
	}
	change, err := urGroupRolesChangeOf(read, options)
	if err != nil {
		return err
	}
	plan, err := sidecar.PlanDirectoryRoles(ctx, actor, change)
	if err != nil {
		return urGroupRolesError(err)
	}
	access, err := cli.teamAccess(ctx, actor.network)
	if err != nil {
		return err
	}
	names := newUrTeamNames(access, nil)
	for _, line := range urGroupRolesPlanLines(read, names, plan) {
		cli.printf("%s\n", sidecar.ApprovalPrintable(line))
	}
	if policy := plan.Policy; policy != nil {
		cli.printConfigLeftOut(policy.LeftOut)
		cli.printAclEffects(names, policy.Effects, policy.EffectCount, policy.Warnings)
		cli.printAclAddressMoves(names, policy.AddressMoves, true)
		if confirmed, err := cli.confirmAclWarnings(names, policy.Warnings); err != nil || !confirmed {
			if err == nil {
				cli.printf("nothing changed\n")
			}
			return err
		}
	}
	for _, inbox := range plan.Inboxes {
		cli.printf("%s\n", sidecar.ApprovalPrintable(inbox.Notice))
	}
	question := "sign this?"
	if plan.Held() {
		if !urOptionBool(options, "--lose-inboxes") {
			return errUrMemberRoleInboxHeld
		}
		question = "change the roles and lose what the lines above name?"
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	signed, err := sidecar.SignDirectoryRoles(ctx, actor, plan, plan.Held())
	if err != nil {
		if 0 < signed.StepCount {
			cli.printf("A part of it is made, and the rest isn't. To see what is left: ur admin group-roles\n")
		}
		return urGroupRolesError(err)
	}
	switch {
	case signed.Pending:
		cli.printf("Signed. The network's answer was lost, so the same signature is sent again until it lands. Then look at what is left: ur admin group-roles\n")
	case signed.Waits:
		cli.printf("Signed. It takes effect once %d admins have signed it, within 3 days: ur admin changes\n", plan.Needed)
	default:
		cli.printf("Done.\n")
	}
	return nil
}
