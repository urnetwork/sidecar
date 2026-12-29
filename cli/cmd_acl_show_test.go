// ur acl show: every rule with the id that names it, the people of each role, and the policy file exact where it goes to
// a file and clean on a terminal. Synthetic values only.

package cli

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

func TestUrAclShowNamesEachRule(t *testing.T) {
	world := newTestUrAclWorld(t)
	access := world.stand.access
	access.ConfigVersion, access.Saved = 12, &sidecar.TeamAccessSaved{TimeMs: 1798156800000, MemberId: &world.ana}
	access.Rules = append(access.Rules[:1], &sidecar.TeamAccessRule{RuleId: sidecar.NewId(), Kind: sidecar.TeamAccessRuleRequest, Src: []string{"autogroup:member"},
		Dst: []string{"tag:db"}, Allow: []string{"ssh"}, Approver: []string{"group:ops"}, Approvers: 2, MaxExpiryMs: 8 * 3600 * 1000, Note: "nights\x1b[2J\u202e"})
	access.Proposals = []*sidecar.TeamAccessProposal{{ProposalId: "ab"}}
	if code := world.run(nil, "show"); code != urExitOk {
		t.Fatalf("exit %d, %s", code, world.errs)
	}
	text := world.out.String()
	for _, want := range []string{
		"by ana@team.example, as version 12\n",
		"Rules:\n  " + world.rule.String() + "  db\n    group:ops may dial on ip:10.1.0.0/16, ports 5432\n",
		"Rules for asking:\n  " + access.Rules[1].RuleId.String() + "\n    autogroup:member may ask for ssh on tag:db\n    decided by 2 of group:ops, for 8h at the most\n",
		"  Admin: ana@team.example\n", "  Network admin: nobody\n", "Groups:\n  group:ops: ana@team.example\n",
		"1 change waits for signatures: ur admin changes\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("it doesn't show %q:\n%s", want, text)
		}
	}
	if strings.ContainsAny(text, "\x1b\u202e") {
		t.Errorf("it prints a terminal's own signs: %q", text)
	}
	// a role of the team's own stands under its name, and a team with one Owner is told what that means
	role := sidecar.NewId()
	access.OneOwner, access.Roles = true, append(access.Roles, &sidecar.TeamAccessRole{Kind: sidecar.TeamAccessRoleOwn, Name: "Design", RoleId: &role, Group: "group:design", Range: "16.0/24", DeviceIds: []sidecar.Id{sidecar.NewId()}})
	access.RoleRights = []*sidecar.TeamAccessRoleRights{{RoleId: role, Rights: []string{"read", "devices"}, MemberIds: []sidecar.Id{world.kim}}}
	if code := world.run(nil, "show"); code != urExitOk || !strings.Contains(world.out.String(), "This team has one Owner.") ||
		!strings.Contains(world.out.String(), "Roles of your own:\n  Design ("+role.String()+"): nobody, 1 device, addresses 16.0/24, rights: read, devices\n") {
		t.Errorf("an own role: exit %d, %s", code, world.out)
	}
	access.HasDocument, access.Saved, access.Rules, access.Proposals = false, nil, nil, nil
	if code := world.run(nil, "show"); code != urExitOk || !strings.Contains(world.out.String(), "ur acl start") {
		t.Errorf("no document: exit %d, %s", code, world.out)
	}
}

func TestUrAclShowGivesTheFile(t *testing.T) {
	target := &testUrAclTarget{source: "{\n\t// theirs\x1b[2J\n\t\"grants\": []\n}\n"}
	cli, stdout, stderr := newTestUrCli(startTestControlDaemon(t, target, nil).socketPath)
	if code := cli.main(context.Background(), []string{"ur", "acl", "show", "--file"}); code != urExitOk || stdout.String() != target.source {
		t.Errorf("exit %d, the file is %q", code, stdout)
	}
	// what it is stands beside the file and never in it
	if said := fmt.Sprintf("config version %d;", testUrAclSourceVersion); !strings.Contains(stderr.String(), said) {
		t.Errorf("a saved policy comes without %q: %q", said, stderr)
	}
	stdout.Reset()
	cli.stdoutIsTerminal = func() bool { return true }
	if code := cli.main(context.Background(), []string{"ur", "acl", "show", "--file"}); code != urExitOk || stdout.String() != "{\n  // theirs[2J\n  \"grants\": []\n}\n" {
		t.Errorf("exit %d, the terminal gets %q", code, stdout)
	}
}
