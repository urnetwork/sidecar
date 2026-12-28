// ur team leave against a fake daemon and a scripted server.

package cli

import (
	"context"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The person reads what ends and what stays, says yes, and one command with these three fields and no other goes out.
// A no, a refusal and a lost answer each say how the person stands.
func TestUrTeamLeave(t *testing.T) {
	networkId, memberId := sidecar.Id{0x4e, 7}, sidecar.Id{0x4d, 7}
	body := `{"network_id":"` + networkId.String() + `","network_name":"acme","member_id":"` + memberId.String() + `"}`
	for _, test := range []struct {
		name   string
		yes    string
		answer string
		err    error
		runs   int
		exit   int
		says   string
	}{
		{name: "yes", yes: "y", answer: `{"left":true,"signature_owed":true}`, runs: 1, says: "You left acme.\n"},
		{name: "no", yes: "n", says: urTeamStillIn},
		{name: "the last Owner", yes: "y", answer: `{"error":{"code":"last_owner","message":"m"}}`, runs: 1, exit: urExitFailed, says: "Make somebody else an Owner first, or delete the Team"},
		{name: "too few admins", yes: "y", answer: `{"error":{"code":"too_few_admins","message":"m"}}`, runs: 1, exit: urExitFailed, says: "lower the number of signatures"},
		{name: "another name", yes: "y", answer: `{"error":{"code":"changed","message":"m"}}`, runs: 1, exit: urExitFailed, says: "You are still in the Team."},
		{name: "a code that ur doesn't know", yes: "y", answer: `{"error":{"code":"new","message":"Synthetic words."}}`, runs: 1, exit: urExitFailed, says: "Synthetic words. " + urTeamStillIn},
		{name: "refused", yes: "y", err: &urcliHttpError{Status: 403}, runs: 1, exit: urExitFailed, says: urTeamStillIn},
		{name: "an answer that was lost", yes: "y", err: errUrcliAnswerLost, runs: 1, exit: urExitFailed, says: "You may have left all the same"},
		{name: "an answer that says nothing", yes: "y", answer: `{}`, runs: 1, exit: urExitFailed, says: "didn't say that you left"},
	} {
		runs := []*sidecar.AdminCommand{}
		previous := urAdminRunCommand
		urAdminRunCommand = func(ctx context.Context, cli *urCli, command *sidecar.AdminCommand, network *urAdminNetwork, device bool) ([]byte, error) {
			runs = append(runs, command)
			return []byte(test.answer), test.err
		}
		t.Cleanup(func() { urAdminRunCommand = previous })
		cli, stdout, stderr := startTestUrSocketCli(t, &sidecar.DaemonMethod{Name: urMethodTeamOwn, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return &urTeamOwnReply{NetworkId: networkId, MemberId: &memberId}, nil
		}})
		tty := &testTty{lines: []string{test.yes}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		exit := testUrRun(cli, "team", "leave", "acme")
		if exit != test.exit || len(runs) != test.runs || !strings.Contains(stdout.String()+stderr.String(), test.says) {
			t.Errorf("%s: exit %d after %d commands: %q %q", test.name, exit, len(runs), stdout, stderr)
		}
		if test.runs == 1 && (runs[0].Method != "POST" || runs[0].Path != "/network/member-leave" || string(runs[0].Body) != body) {
			t.Errorf("%s: sent %s %s %s", test.name, runs[0].Method, runs[0].Path, runs[0].Body)
		}
		checkTestUrAdminTeamText(t, test.name, tty.written.String(), []string{"Your own account stays.", "The Team keeps its files", "once an admin confirms", "Only an invite brings you back.", "Leave acme?"}, nil)
	}
}

// Only a member's own computer can say whose place would end, and with no terminal nothing is asked of the server.
func TestUrTeamLeaveNeedsAMemberAndATerminal(t *testing.T) {
	runs := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string { return `{"left":true}` })
	target := &testUrEraseTarget{testUrDaemonTarget: &testUrDaemonTarget{}}
	daemon := startTestControlDaemon(t, target, nil)
	networkId := sidecar.NewId()
	if err := daemon.daemon.AddSidecar(networkId, newTestUrHosted(t)(networkId)); err != nil {
		t.Fatal(err)
	}
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"y"}}, nil }
	if exit := testUrRun(cli, "team", "leave", "acme"); exit != urExitFailed || len(*runs) != 0 || !strings.Contains(stderr.String(), "is no member's yet") {
		t.Errorf("a computer that isn't in: exit %d, %d commands: %q %q", exit, len(*runs), stdout, stderr)
	}
	memberId := sidecar.NewId()
	cli, _, stderr = startTestUrSocketCli(t, &sidecar.DaemonMethod{Name: urMethodTeamOwn, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
		return &urTeamOwnReply{NetworkId: networkId, MemberId: &memberId}, nil
	}})
	if exit := testUrRun(cli, "team", "leave", "acme"); exit != urExitFailed || len(*runs) != 0 {
		t.Errorf("no terminal: exit %d, %d commands: %q", exit, len(*runs), stderr)
	}
}
