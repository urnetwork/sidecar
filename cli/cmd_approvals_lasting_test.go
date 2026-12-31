package cli

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A daemon with the person's lasting approvals.
type testUrLasting struct {
	reading *sidecar.StandingApprovalsReading
	readErr error
	refused string
	untold  bool
	asksId  *sidecar.Id
	// the params of each take-back
	taken []string
}

func startTestUrLasting(t *testing.T, lasting *testUrLasting) *testUrDaemon {
	t.Helper()
	return startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range []*sidecar.DaemonMethod{
			{Name: sidecar.DaemonMethodApprovalsStanding, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				if lasting.readErr != nil {
					return nil, lasting.readErr
				}
				return &sidecar.DaemonStandingApprovalsReply{Reading: lasting.reading}, nil
			}},
			{Name: sidecar.DaemonMethodApprovalsTakeBack, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				lasting.taken = append(lasting.taken, string(call.Params))
				if lasting.refused != "" {
					return &sidecar.DaemonStandingApprovalsReply{Refused: lasting.refused}, nil
				}
				return &sidecar.DaemonStandingApprovalsReply{TakenBack: &sidecar.StandingApprovalTakenBack{Approval: lasting.reading.Approvals[0], Untold: lasting.untold, AsksId: lasting.asksId}}, nil
			}},
		} {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func newTestUrLastingShare(deskId sidecar.Id, phoneId sidecar.Id) *sidecar.StandingApproval {
	return &sidecar.StandingApproval{
		Id: "program_share:ab12", Kind: sidecar.StandingApprovalProgramShare, Name: "daily\u202e digest\nTake", Host: "digest.example",
		SidecarId: deskId, SidecarName: "desk", ApprovedOn: &phoneId, ApprovedOnName: "phone", ApprovedMs: 1_800_000_000_000,
		ApprovalIds: []sidecar.Id{sidecar.NewId()},
	}
}

// The list says of each approval what it is, for which device, who approved it, when it ends and how to take it back, or
// where that can be done. It says that nothing stands only when every kind was read.
func TestUrApprovalsLastingLists(t *testing.T) {
	deskId, phoneId := sidecar.NewId(), sidecar.NewId()
	lasting := &testUrLasting{reading: &sidecar.StandingApprovalsReading{
		CanTakeBack: true,
		Approvals: []*sidecar.StandingApproval{
			newTestUrLastingShare(deskId, phoneId),
			{Id: "template:one", Kind: sidecar.StandingApprovalTemplate, Action: "mail_send", SidecarId: deskId, ApprovedOn: &deskId, ApprovedOnName: "desk",
				Channel: "presence", ExpiresMs: 1_800_000_000_000, Uses: 5, UsesLeft: 3, Tainted: true},
			{Id: "repository:git.example/a$(b)", Kind: sidecar.StandingApprovalRepository, Name: "git.example/a", CloudComputers: true},
			{Id: "listen:two", Kind: sidecar.StandingApprovalListen, SidecarId: phoneId, SidecarName: "phone", EndsOn: &phoneId, EndsOnName: "phone"},
			{Id: "route:three", Kind: sidecar.StandingApprovalRoute, SidecarId: phoneId, AdminEnds: true},
			{Id: "forward:five", Kind: sidecar.StandingApprovalForward, SidecarId: deskId, ApproverEnds: true},
			{Id: "later:four", Kind: "a_later_kind", SidecarId: deskId},
			{Id: "expose:six", Kind: sidecar.StandingApprovalExpose, Name: "8080, 192.0.2.0/24", SidecarId: deskId, SidecarName: "desk", ApprovedOn: &deskId, ApprovedOnName: "desk", Channel: "unlock"},
			{Id: "egress:seven", Kind: sidecar.StandingApprovalEgress, EgressMode: "none", SidecarId: deskId, SidecarName: "desk"},
			{Id: "group_address:eight", Kind: sidecar.StandingApprovalGroupAddress, Name: "billing@acme.example", SidecarId: deskId, SidecarName: "desk"},
			{Id: "spending_limit:nine", Kind: sidecar.StandingApprovalSpendingLimit, Name: "$10.00", Period: sidecar.StandingApprovalPeriodDay, ForAgentId: &phoneId, SidecarId: deskId, SidecarName: "desk"},
			{Id: "mail_server:ten", Kind: sidecar.StandingApprovalMailServer, Name: "old-mail.example", SidecarId: deskId, SidecarName: "desk", ApprovedOn: &deskId, ApprovedOnName: "desk",
				Channel: "unlock", ExpiresMs: 1_800_000_000_000},
		},
		Ended: []*sidecar.StandingApprovalEnded{{Approval: &sidecar.StandingApproval{Kind: sidecar.StandingApprovalFinish, Name: "git.example/c"}, EndedOnName: "phone", EndedMs: 1_800_000_000_000}},
	}}
	cli, stdout, stderr := newTestUrCli(startTestUrLasting(t, lasting).socketPath)
	list := func(args ...string) string {
		t.Helper()
		stdout.Reset()
		if code := cli.main(t.Context(), append([]string{"ur", "approvals", "lasting"}, args...)); code != urExitOk {
			t.Fatalf("exit %d: %q %q", code, stdout, stderr)
		}
		return stdout.String()
	}
	out := list()
	for _, line := range []string{
		"Share a program  daily digest Take  digest.example\n  for desk\n  approved on phone, 2027-01-15T08:00:00Z\n  until you take it back\n  ur approvals take-back program_share:ab12\n",
		"Several uses of mail_send\n  for " + deskId.String() + "\n  approved with the key on desk\n  until 2027-01-15T08:00:00Z, uses left: 3 of 5\n  the agent read content from outside",
		"Use a git repository  git.example/a\n  you set this up yourself\n  until you take it back\n  agents on your cloud computers can use it too\n  ur approvals take-back 'repository:git.example/a$(b)'\n",
		"  take this back on phone\n",
		"  until it is taken back\n  an admin of the network can take this back\n",
		"  until it is taken back\n  the person who approved this can take it back\n",
		"Access request\n",
		"Let your network in  8080, 192.0.2.0/24\n  for desk\n  approved on desk\n  until you take it back\n  ur approvals take-back expose:six\n",
		"The way to the internet  none\n  for desk\n",
		"A group's mail address  billing@acme.example\n",
		"A higher spending limit  $10.00 a day\n  for desk\n  for the agent " + phoneId.String() + "\n",
		"Send mail to an unverified server  old-mail.example\n  for desk\n  approved on desk\n  until 2027-01-15T08:00:00Z\n  ur approvals take-back mail_server:ten\n",
		"\nNo longer allowed\nFinish without asking  git.example/c\n  taken back on phone, 2027-01-15T08:00:00Z\n",
	} {
		if !strings.Contains(out, line) {
			t.Errorf("no %q in:\n%s", line, out)
		}
	}
	if strings.Contains(out, "take-back listen:two") || strings.Contains(out, "take-back route:three") || strings.Contains(out, "take-back forward:five") || strings.Contains(out, "isn't complete") {
		t.Errorf("printed:\n%s", out)
	}
	if named := list("--network=synthetic-net"); !strings.Contains(named, "ur approvals take-back --network=synthetic-net program_share:ab12\n") {
		t.Errorf("with a network named:\n%s", named)
	}
	reading := &sidecar.StandingApprovalsReading{}
	if err := json.Unmarshal([]byte(list("--json")), reading); err != nil || len(reading.Approvals) != len(lasting.reading.Approvals) {
		t.Errorf("--json: %v", err)
	}

	lasting.reading.CanTakeBack = false
	if out := list(); strings.Contains(out, "take-back") || !strings.Contains(out, urLastingOtherDevice) {
		t.Errorf("on a device that takes nothing back:\n%s", out)
	}
	lasting.reading = &sidecar.StandingApprovalsReading{CanTakeBack: true, Unread: []sidecar.StandingApprovalKind{sidecar.StandingApprovalRepository}}
	if out := list(); out != urApprovalsLastingUnread+"\n" {
		t.Errorf("with a kind unread: %q", out)
	}
	lasting.reading.Unread = nil
	if out := list(); out != "nothing is allowed for longer than one time\n" {
		t.Errorf("with none: %q", out)
	}

	lasting.readErr = sidecar.ErrHarnessPersonOnly
	stderr.Reset()
	if code := cli.main(t.Context(), []string{"ur", "approvals", "lasting"}); code != urExitFailed || !strings.Contains(stderr.String(), sidecar.ErrHarnessPersonOnly.Error()) {
		t.Errorf("under an agent: exit %d: %q", code, stderr)
	}
}

// A take-back shows what it ends and is sent on a yes alone, and says what came of it.
func TestUrApprovalsTakeBackAsks(t *testing.T) {
	const id = "program_share:0123456789abcdeffedcba9876543210"
	asksId := sidecar.NewId()
	for _, test := range []struct {
		name string
		// what the person answers, "" for a command with no terminal
		answer  string
		id      string
		refused string
		untold  bool
		asksId  *sidecar.Id
		unread  bool
		blocked bool
		code    int
		asks    bool
		sent    bool
		says    string
	}{
		{name: "yes", answer: "yes", id: id, code: urExitOk, asks: true, sent: true, says: "taken back\n"},
		{name: "the id with dashes", answer: "yes", id: "program_share:01234567-89AB-CDEF-FEDC-BA9876543210", code: urExitOk, asks: true, sent: true, says: "taken back\n"},
		{name: "the start of the id", answer: "yes", id: id[:len(id)-24], code: urExitFailed, says: "no lasting approval has this id"},
		{name: "untold", answer: "yes", id: id, untold: true, code: urExitOk, asks: true, sent: true, says: "your other devices don't show it yet"},
		{name: "asks once more", answer: "yes", id: id, asksId: &asksId, code: urExitOk, asks: true, sent: true, says: "it stands until you approve this: ur approve " + asksId.String() + "\n"},
		{name: "no", answer: "n", id: id, code: urExitOk, asks: true, says: "nothing changed"},
		{name: "no terminal", id: id, code: urExitFailed, says: "terminal"},
		{name: "ended meanwhile", answer: "yes", id: id, refused: sidecar.StandingApprovalRefusedGone, code: urExitOk, asks: true, sent: true, says: urApprovalsTakeBackGone},
		{name: "unread", answer: "yes", id: id, refused: sidecar.StandingApprovalRefusedUnread, code: urExitFailed, asks: true, sent: true, says: "nothing was taken back"},
		{name: "a later refusal", answer: "yes", id: id, refused: "a_later_refusal", code: urExitFailed, asks: true, sent: true, says: "wasn't taken back"},
		{name: "another device's", answer: "yes", id: id, blocked: true, code: urExitFailed, says: "take this back on phone"},
		{name: "not listed", answer: "yes", id: "program_share:none", code: urExitFailed, says: "no lasting approval has this id"},
		{name: "not listed and unread", answer: "yes", id: "program_share:none", unread: true, code: urExitFailed, says: "the list isn't complete"},
	} {
		deskId, phoneId := sidecar.NewId(), sidecar.NewId()
		approval := newTestUrLastingShare(deskId, phoneId)
		approval.Id = id
		if test.blocked {
			approval.EndsOn, approval.EndsOnName = &phoneId, "phone"
		}
		lasting := &testUrLasting{refused: test.refused, untold: test.untold, asksId: test.asksId,
			reading: &sidecar.StandingApprovalsReading{CanTakeBack: true, Approvals: []*sidecar.StandingApproval{approval}}}
		if test.unread {
			lasting.reading.Unread = []sidecar.StandingApprovalKind{sidecar.StandingApprovalListen}
		}
		cli, stdout, stderr := newTestUrCli(startTestUrLasting(t, lasting).socketPath)
		tty := &testTty{lines: []string{test.answer}}
		if test.answer != "" {
			cli.openTty = func() (urTty, error) { return tty, nil }
		}
		code := cli.main(t.Context(), []string{"ur", "approvals", "take-back", test.id})
		if printed := stdout.String() + stderr.String(); code != test.code || !strings.Contains(printed, test.says) {
			t.Errorf("%s: exit %d, printed %q", test.name, code, printed)
		}
		sent := []string{}
		if test.sent {
			sent = []string{`{"id":"` + id + `"}`}
		}
		if !slices.Equal(lasting.taken, sent) {
			t.Errorf("%s: sent %q", test.name, lasting.taken)
		}
		if shown := tty.written.String(); test.asks != strings.Contains(shown, "Its link stops serving it.") || test.asks != strings.Contains(shown, "take this approval back?") {
			t.Errorf("%s: the terminal showed %q", test.name, shown)
		}
	}
}

// Every kind that the daemon lists has its words.
func TestUrApprovalsLastingKindsHaveWords(t *testing.T) {
	for kind, words := range urLastingKinds {
		if words.what == "" || words.ends == "" {
			t.Errorf("%s has no words", kind)
		}
	}
}
