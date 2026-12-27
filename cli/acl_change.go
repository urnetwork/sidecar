// A change of the access policy that ur makes by edits and not by a file (ur acl rule, group and role; DESIGN-UI TM6, TM7;
// §8.8's Saving), through the daemon's team.access.edit methods:
//
//	plan   the edits over the policy in force: what each changes in the document, whom it lets in and shuts out, what to
//	       think of twice, and the tests it would fail. A person whom the rules name for the first time is looked up in the
//	       member list, by its own authorization in the browser, as for ur acl push
//	left   people who left the network and whom the policy still names stop every save. ur asks once whether they come out
//	ask    on /dev/tty alone: a yes for each warning that takes one, then one for the change
//	save   by the plan's digest, so what is saved is what was shown. If the policy moved meanwhile, nothing is saved
//
// The save is refused under an agent's shell, and none of this is an MCP tool.

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
)

// One change, and the Team's access that it was made from.
type urAclChange struct {
	network string
	edits   []*sidecar.AclPolicyEdit
	access  *sidecar.TeamAccess
	// what is asked at the end
	question string
}

// The network's access as this computer's daemon reads it.
func (self *urCli) teamAccess(ctx context.Context, network string) (*sidecar.TeamAccess, error) {
	access := &sidecar.TeamAccess{}
	if err := self.callDaemon(ctx, sidecar.DaemonMethodTeamAccess, &sidecar.DaemonTeamAccessParams{Network: network}, false, access); err != nil {
		return nil, err
	}
	return access, nil
}

// Shows change and saves it on a yes.
func (self *urCli) changeAcl(ctx context.Context, change *urAclChange) error {
	// a caller with no terminal is refused before anything is planned, as ur acl push is
	tty, err := self.openTty()
	if err != nil {
		return fmt.Errorf("%w: a change of the access rules needs a person on a terminal: %w", errUrNoTty, err)
	}
	tty.Close()

	params := &sidecar.DaemonTeamRulesParams{Network: change.network, Editing: &sidecar.AclPolicyEditing{Edits: change.edits}}
	plan, err := self.planAclEdits(ctx, params)
	if err != nil {
		return urAclEditError(err)
	}
	names := newUrTeamNames(change.access, plan.People)
	edits := params.Editing.Edits
	switch {
	case len(plan.Conflicts) != 0:
		return errors.New("nothing saved: the rules changed meanwhile, so what you named isn't there any more. Read them again: ur acl show")
	case len(plan.Refusals) != 0:
		for _, refusal := range plan.Refusals {
			fmt.Fprintf(self.stderr, "%s\n", urAclRefusalLine(edits, refusal))
		}
		return errors.New("nothing saved: the rules don't take this change")
	case len(plan.Departed) != 0:
		return fmt.Errorf("nothing saved: the rules still name people who left: %s", sidecar.ApprovalPrintable(strings.Join(plan.Departed, ", ")))
	case plan.Unchanged:
		self.printf("The rules say this already. Nothing changed.\n")
		return nil
	}

	self.printConfigLeftOut(plan.LeftOut)
	for _, line := range urAclChangeLines(plan.Changes) {
		self.printf("%s\n", line)
	}
	for _, person := range plan.People {
		self.printf("%s\n", sidecar.ApprovalPrintable(fmt.Sprintf("New in the rules: %s is member %s, %s, with %d devices",
			person.Email, person.MemberId, urTeamRoleText(person.Role), len(person.DeviceIds))))
	}
	self.printAclEffects(names, plan.Effects, plan.EffectCount, plan.Warnings)
	self.printAclAddressMoves(names, plan.AddressMoves, true)
	if 0 < plan.RepoCount {
		self.printf("Other devices may read %d repos from then on.\n", plan.RepoCount)
	}
	if plan.ProgramsShare != "" {
		self.printf("programs.share: %s\n", sidecar.ApprovalPrintable(plan.ProgramsShare))
	}
	if len(plan.Failed) != 0 {
		for _, check := range plan.Failed {
			self.printf("%s\n", urAclFailedCheckLine(check))
		}
		return errors.New("nothing saved: a test of the policy fails. Change the test with the rule in a file, and save it by ur acl push")
	}
	switch {
	case plan.PreviewOnly:
		return errors.New("nothing saved: this computer can show the change and can't save it. Save it on a computer whose storage takes the team's settings")
	case plan.Digest == "":
		return errors.New("the daemon returned no complete plan of the change")
	}

	confirmed, err := self.confirmAclWarnings(names, plan.Warnings)
	if err == nil && confirmed {
		confirmed, err = confirmOnTty(self, change.question)
	}
	if err != nil {
		return err
	}
	if !confirmed {
		self.printf("nothing changed\n")
		return nil
	}
	params.Digest = plan.Digest
	reply := &sidecar.DaemonTeamRulesSaveReply{}
	if err := self.callDaemon(ctx, sidecar.DaemonMethodTeamRulesSave, params, true, reply); err != nil {
		return urAclEditError(err)
	}
	self.printConfigLeftOut(reply.LeftOut)
	self.printf("Saved. In force from the base at %d.\n", reply.N)
	return nil
}

// Plans params' edits. It looks people up whom the policy doesn't name yet, and takes people out who left, each once at
// the most, and params holds what it added.
func (self *urCli) planAclEdits(ctx context.Context, params *sidecar.DaemonTeamRulesParams) (*sidecar.AclPolicyEditPlan, error) {
	lookedUp, asked := false, false
	for {
		plan := &sidecar.AclPolicyEditPlan{}
		if err := self.callDaemon(ctx, sidecar.DaemonMethodTeamRulesPlan, params, false, plan); err != nil {
			return nil, err
		}
		if emails := urAclUnknownPeople(params.Editing.Edits, plan.Refusals); len(emails) != 0 {
			if lookedUp {
				return nil, errors.New(sidecar.ApprovalPrintable("nothing saved: not in the network whose rules you change: " + strings.Join(emails, ", ") +
					". The member list is of the network that you signed in to in the browser, so sign in to this one there"))
			}
			lookedUp = true
			network, err := self.adminNetwork(ctx, params.Network, true)
			if err != nil {
				return nil, err
			}
			members, err := self.aclMemberProposals(ctx, network, emails)
			if err != nil {
				return nil, err
			}
			params.Editing.Members = members
			continue
		}
		if !asked && len(plan.Departed) != 0 && len(plan.Conflicts) == 0 && len(plan.Refusals) == 0 {
			asked = true
			drop, err := confirmOnTty(self, sidecar.ApprovalPrintable(fmt.Sprintf(
				"These people left, and the rules still name them: %s. Take them out of the rules too?", strings.Join(plan.Departed, ", "))))
			if err != nil {
				return nil, err
			}
			if drop {
				for _, email := range plan.Departed {
					params.Editing.Edits = append(params.Editing.Edits, &sidecar.AclPolicyEdit{Act: sidecar.AclPolicyEditPersonDrop, Email: email})
				}
				continue
			}
		}
		return plan, nil
	}
}

// The people whom the edits name and the policy doesn't yet, where nothing else is wrong with the edits.
func urAclUnknownPeople(edits []*sidecar.AclPolicyEdit, refusals []*sidecar.AclPolicyEditRefusal) []string {
	emails := []string{}
	for _, refusal := range refusals {
		if refusal.Reason != sidecar.AclPolicyRefusedPerson || refusal.Text != "" || refusal.Value == "" || refusal.Edit < 0 || len(edits) <= refusal.Edit {
			return nil
		}
		if !slices.Contains(emails, refusal.Value) {
			emails = append(emails, refusal.Value)
		}
	}
	return emails
}

// The daemon's refusals that a person can do something about, in their words.
func urAclEditError(err error) error {
	if err != nil && strings.Contains(err.Error(), sidecar.ErrAclPolicyEditNoDocument.Error()) {
		return errors.New("this network has no access rules of its own, so each person's devices reach everything. To begin with a team's first rules: ur acl start")
	}
	return err
}

// What the edits change in the document, as it writes it: a line that goes with -, one that comes with +.
func urAclChangeLines(changes []*sidecar.AclPolicyEditChange) []string {
	lines := []string{}
	add := func(mark string, text string) {
		for _, line := range strings.Split(strings.Trim(text, "\n"), "\n") {
			lines = append(lines, sidecar.ApprovalPrintable("  "+mark+" "+strings.ReplaceAll(line, "\t", "  ")))
		}
	}
	for _, change := range changes {
		if change == nil {
			continue
		}
		switch change.Act {
		case sidecar.AclPolicyEditPersonAdd:
			add("+", change.Email+" in "+change.Group)
			continue
		case sidecar.AclPolicyEditPersonRemove:
			add("-", change.Email+" in "+change.Group)
			continue
		case sidecar.AclPolicyEditGroupAdd:
			add("+", change.Group)
			continue
		case sidecar.AclPolicyEditStart:
			add("+", "the rules that a new team starts with")
			continue
		}
		if change.Before != "" {
			add("-", change.Before)
		}
		if change.After != "" {
			add("+", change.After)
		}
		if change.Before == "" && change.After == "" {
			add("*", strings.TrimSpace(strings.ReplaceAll(change.Act, "_", " ")+" "+change.Email+change.Group+change.Role))
		}
	}
	return lines
}

// The option that gives a field of a rule, by the name the core refuses it by.
var urAclFieldOptions = map[string]string{
	"src": "--src", "dst": "--dst", "allow": "--allow", "ports": "--ports", "via": "--via", "expires": "--expires", "note": "--note",
	"approver": "--approver", "approvers": "--approvers", "max_expiry": "--max-expiry", "email": "the person", "group": "the group",
	"range": "--range", "tag": "--tag", "name": "the name",
}

// Why the core refuses an edit, by its reason; "" for one whose own words say it best.
var urAclRefusalTexts = map[string]string{
	sidecar.AclPolicyRefusedText:       "a rule can't name this",
	sidecar.AclPolicyRefusedPlace:      "this can't stand here",
	sidecar.AclPolicyRefusedEmpty:      "every rule needs it",
	sidecar.AclPolicyRefusedDirectory:  "your sign-in provider keeps this group, so its people change there",
	sidecar.AclPolicyRefusedRole:       "a role of the team is made of this group. Remove the role first",
	sidecar.AclPolicyRefusedRule:       "the parts of this rule don't go together",
	sidecar.AclPolicyRefusedPerson:     "nobody of this network has this address",
	sidecar.AclPolicyRefusedGroup:      "there is no such group",
	sidecar.AclPolicyRefusedTag:        "there is no such tag",
	sidecar.AclPolicyRefusedNetwork:    "this network isn't known here",
	sidecar.AclPolicyRefusedRoleRights: "this role still gives rights. Take them first: ur acl role rights <role> --none",
	sidecar.AclPolicyRefusedName:       "no role can have this name, or another one has it. Choose another name",
	sidecar.AclPolicyRefusedRepo:       "there is no such repository",
	sidecar.AclPolicyRefusedLimit:      "that is more than your plan allows",
}

// Why the policy doesn't take an edit, as ur prints it.
func urAclRefusalLine(edits []*sidecar.AclPolicyEdit, refusal *sidecar.AclPolicyEditRefusal) string {
	what := urAclFieldOptions[refusal.Field]
	if what == "" {
		what = refusal.Field
	}
	if refusal.Value != "" {
		what = strings.TrimSpace(what + " " + refusal.Value)
	}
	why := urAclRefusalTexts[refusal.Reason]
	ofRole := 0 <= refusal.Edit && refusal.Edit < len(edits) && strings.HasPrefix(edits[refusal.Edit].Act, "role_")
	if ofRole && slices.Contains([]string{sidecar.AclPolicyRefusedText, sidecar.AclPolicyRefusedRule, sidecar.AclPolicyRefusedLimit, sidecar.AclPolicyRefusedEmpty}, refusal.Reason) {
		// those words are for a rule; the core says what a role lacks
		why = ""
		if refusal.Text == "" {
			why = "a role can't have this"
		}
	}
	switch {
	case refusal.Reason == sidecar.AclPolicyRefusedFeature && ofRole:
		why = "this team hasn't turned on roles of its own. An Owner or Admin does: ur admin settings --feature=team_roles"
	case why == "":
		why = refusal.Text
	case refusal.Text != "":
		why += " (" + refusal.Text + ")"
	}
	if why == "" {
		why = refusal.Reason
	}
	if what != "" {
		why = what + ": " + why
	}
	return sidecar.ApprovalPrintable(why)
}

// A test of the policy that the change fails.
func urAclFailedCheckLine(check *sidecar.AclPolicyEditFailedCheck) string {
	wants := map[string]string{"accept": "wants it allowed", "deny": "wants it refused"}[check.List]
	line := fmt.Sprintf("FAIL test %d: %s %s", check.At.Index+1, check.Src, check.Check)
	if wants != "" {
		line += ", and the test " + wants
	}
	if check.Unjudged {
		line += " (this computer can't tell)"
	}
	if check.Before {
		line += " (it fails without the change too)"
	}
	if check.Reason != "" {
		line += ": " + check.Reason
	}
	return sidecar.ApprovalPrintable(line)
}

// A built-in role's name in words: network_admin is "Network admin".
func urTeamRoleText(role string) string {
	if role == "" {
		return "no role"
	}
	text := strings.ReplaceAll(role, "_", " ")
	if text == "it admin" {
		return "IT admin"
	}
	return strings.ToUpper(text[:1]) + text[1:]
}

// ur acl start: the rules a new team starts with, on a network that has none.
func runUrAclStart(ctx context.Context, cli *urCli, network string) error {
	access, err := cli.teamAccess(ctx, network)
	if err != nil {
		return err
	}
	if access.HasDocument {
		return errors.New("this network has access rules already: ur acl show")
	}
	return cli.changeAcl(ctx, &urAclChange{
		network: network, access: access, edits: []*sidecar.AclPolicyEdit{{Act: sidecar.AclPolicyEditStart}},
		question: "sign and save these as the network's access rules?",
	})
}
