package cli

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// ur admin members suspend asks first and a no runs nothing; restore asks nothing, since it is what undoes it. Each is
// one command with a statement that the daemon signs for it alone, and an answer that doesn't say it was done is no
// success. Without a daemon neither asks the server for anything.
func TestAdminMembersSuspendAndRestore(t *testing.T) {
	memberId := sidecar.NewId()
	answer := fmt.Sprintf(`{"member_id":%q,"suspended":true}`, memberId)
	runs := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string { return answer })
	for _, verb := range []string{"suspend", "restore"} {
		alone, _, stderr := newTestUrCli("")
		alone.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
		if code := alone.main(t.Context(), []string{"ur", "admin", "members", verb, memberId.String()}); code == urExitOk || len(*runs) != 0 || !strings.Contains(stderr.String(), "nothing changed") {
			t.Fatalf("%s with no daemon: exit %d, %d runs: %s", verb, code, len(*runs), stderr)
		}
	}
	target := &testUrAdminMembersTarget{}
	cli, stdout, stderr := newTestUrCli(startTestControlDaemon(t, target, nil).socketPath)
	tty := &testTty{lines: []string{"n"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	run := func(verb string) int {
		stdout.Reset()
		stderr.Reset()
		return cli.main(t.Context(), []string{"ur", "admin", "members", verb, memberId.String()})
	}
	if code := run("suspend"); code != urExitOk || len(*runs) != 0 || target.prompts != 0 || !strings.Contains(stdout.String(), "nothing changed") {
		t.Fatalf("a no: exit %d, %d runs: %s", code, len(*runs), stdout)
	}
	for _, want := range []string{memberId.String(), "They stay in the Team", "only a removal does that"} {
		if !strings.Contains(tty.written.String(), want) {
			t.Errorf("the question doesn't say %q:\n%s", want, tty.written.String())
		}
	}
	tty = &testTty{lines: []string{"yes"}}
	if code := run("suspend"); code != urExitOk || !strings.Contains(stdout.String(), "ur admin members restore "+memberId.String()) {
		t.Fatalf("a yes: exit %d: %s%s", code, stdout, stderr)
	}
	// the answer of a suspension is none for a return
	if code := run("restore"); code == urExitOk {
		t.Fatalf("a return that wasn't done: %s", stdout)
	}
	answer = fmt.Sprintf(`{"member_id":%q,"suspended":false}`, memberId)
	if code := run("restore"); code != urExitOk || !strings.Contains(stdout.String(), "access again") {
		t.Fatalf("a return: exit %d: %s%s", code, stdout, stderr)
	}
	answer = `{"suspended":false,"error":{"message":"Only the team's Owners."}}`
	if code := run("restore"); code == urExitOk || !strings.Contains(stderr.String(), "Only the team's Owners.") {
		t.Fatalf("a refused return: exit %d: %s", code, stderr)
	}
	paths := []string{}
	for _, run := range *runs {
		paths = append(paths, run.command.Method+" "+run.command.Path)
		if string(run.command.Body) != fmt.Sprintf(`{"member_id":%q}`, memberId) || urcliCommandScope(run.command) != "all" {
			t.Errorf("%s sent %s for %s", run.command.Path, run.command.Body, urcliCommandScope(run.command))
		}
		kind := protocol.MemberActKind_MEMBER_ACT_KIND_RESTORE
		if run.command.Path == "/network/member-suspend" {
			kind = protocol.MemberActKind_MEMBER_ACT_KIND_SUSPEND
		}
		if want := kind.String() + " " + memberId.String(); string(run.statement) != want {
			t.Errorf("%s went out with %q, not %q", run.command.Path, run.statement, want)
		}
	}
	if want := []string{"POST /network/member-suspend", "POST /network/member-restore", "POST /network/member-restore", "POST /network/member-restore"}; !slices.Equal(paths, want) {
		t.Errorf("ran %v", paths)
	}
}

// A removal that waits signs nothing, says why and what comes first, and how to end the access now.
func TestAdminMembersRemoveThatWaits(t *testing.T) {
	target := &testUrAdminMembersTarget{plan: &sidecar.MemberRevokePlan{Role: bridge.MemberRole_MEMBER_ROLE_ADMIN, Signatures: 2, AdminSet: true}}
	daemon := startTestControlDaemon(t, target, nil)
	memberId, unsignedId := sidecar.NewId(), sidecar.NewId()
	for _, test := range []struct {
		code string
		more string
		want []string
	}{
		{"admins_unsigned", fmt.Sprintf(`,"unsigned_member_ids":[%q,"rm -rf"]`, unsignedId), []string{"still counts", "ur admin members remove " + unsignedId.String()}},
		{"too_few_admins", "", []string{"too few admins are left"}},
		{"log_unread", "", []string{"couldn't be read"}},
		{"another", "", []string{"synthetic words"}},
	} {
		cli, _, stderr := newTestUrCli(daemon.socketPath)
		cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
		installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string {
			return fmt.Sprintf(`{"error":{"code":%q,"message":"synthetic words.","can_suspend":true%s}}`, test.code, test.more)
		})
		code := cli.main(t.Context(), []string{"ur", "admin", "members", "remove", memberId.String()})
		if code == urExitOk || len(target.signs) != 0 || strings.Contains(stderr.String(), "rm -rf") {
			t.Fatalf("%s: exit %d, signs %v: %s", test.code, code, target.signs, stderr)
		}
		for _, want := range append(test.want, "ur admin members suspend "+memberId.String()) {
			if !strings.Contains(stderr.String(), want) {
				t.Errorf("%s doesn't say %q: %s", test.code, want, stderr)
			}
		}
	}
}

// The members' list says how the admins stand, and nothing where the Team can lose one.
func TestAdminMembersSaysHowTheAdminsStand(t *testing.T) {
	for standing, want := range map[string]string{"": "", "one_left": "If another admin goes", "short": "For that you need a new Team", "another": ""} {
		installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string {
			return mustJson(t, map[string]any{"members": []any{}, "admins_standing": standing})
		})
		cli, stdout, stderr := newTestUrCli("")
		if code := cli.main(t.Context(), []string{"ur", "admin", "members"}); code != urExitOk || !strings.Contains(stdout.String(), want) || want == "" && stdout.Len() != 0 {
			t.Errorf("%q: exit %d: %s%s", standing, code, stdout, stderr)
		}
	}
}
