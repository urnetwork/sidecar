// ur approve on this computer's own request against a fake daemon (cmd_approve_request.go; owner decision 1151): what
// the terminal shows, what goes back to the daemon, and what the person reads where nothing was approved.

package cli

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A daemon that has target's requests and answers approvals.unlock with reply, and what it was asked to approve.
func startTestUrApproveUnlockDaemon(t *testing.T, target urDaemonTarget, reply *sidecar.DaemonApprovalsUnlockReply) (*testUrDaemon, *[]*sidecar.DaemonApprovalsUnlockParams) {
	t.Helper()
	asked := &[]*sidecar.DaemonApprovalsUnlockParams{}
	return startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := registerUrDaemonMethods(daemon, "test", target, osKeyStoreKeyFile, func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
			t.Fatal(err)
		}
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{
			Name: sidecar.DaemonMethodApprovalsUnlock, Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &sidecar.DaemonApprovalsUnlockParams{}
				if err := json.Unmarshal(call.Params, params); err != nil {
					return nil, err
				}
				*asked = append(*asked, params)
				return reply, nil
			},
		}); err != nil {
			t.Fatal(err)
		}
	}), asked
}

// This computer's own request: ur approve shows it whole with its code, sends back the review of what it showed, and
// asks no question of its own, since the unlock is the person's yes. A denial takes the ordinary yes and no unlock.
func TestUrApproveByThisComputersUnlock(t *testing.T) {
	item := testUrDnsRequestItem(t, "")
	item.Channel, item.Review, item.Code = sidecar.ApprovalChannelUnlock, "a synthetic review", "7F3KQM"
	target := &testUrRequestsTarget{requests: []*sidecar.SidecarRequestItem{item}}
	daemon, asked := startTestUrApproveUnlockDaemon(t, target, &sidecar.DaemonApprovalsUnlockReply{Approved: true})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(t.Context(), []string{"ur", "approve", item.ApprovalId.String()}); code != urExitFailed || len(*asked) != 0 {
		t.Fatalf("with no terminal: exit %d, %d asked", code, len(*asked))
	}
	stdout.Reset()
	stderr.Reset()
	tty := &testTty{}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(t.Context(), []string{"ur", "approve", item.ApprovalId.String()}); code != urExitOk || !strings.Contains(stdout.String(), item.ApprovalId.String()+": approve") {
		t.Fatalf("exit %d: %q %q", code, stdout.String(), stderr.String())
	}
	if printed := tty.written.String(); !strings.Contains(printed, "dns_value: 198.51.100.7") || !strings.Contains(printed, "code 7F3KQM") || strings.Contains(printed, "approve it?") {
		t.Errorf("the terminal showed:\n%s", printed)
	}
	if len(*asked) != 1 || (*asked)[0].ApprovalId != item.ApprovalId || (*asked)[0].Review != "a synthetic review" || (*asked)[0].Selected != nil || len(target.requestDecisions) != 0 {
		t.Errorf("asked %+v, decided %v", *asked, target.requestDecisions)
	}

	tty = &testTty{lines: []string{"y"}}
	if code := cli.main(t.Context(), []string{"ur", "approve", item.ApprovalId.String(), "--deny"}); code != urExitOk || len(*asked) != 1 ||
		!slices.Equal(target.requestDecisions, []string{item.ApprovalId.String() + " deny "}) || strings.Contains(tty.written.String(), "7F3KQM") {
		t.Errorf("a denial: exit %d, %d asked, decided %v, the terminal %q", code, len(*asked), target.requestDecisions, tty.written.String())
	}
}

// A no to this sidecar's own request, where the person holds a presence key here: ur asks the plain yes and never speaks
// of the key, which only an approval takes.
func TestUrDeniesItsOwnRequestWithNoKey(t *testing.T) {
	item := testUrDnsRequestItem(t, "")
	item.Channel = protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE
	target := &testUrRequestsTarget{requests: []*sidecar.SidecarRequestItem{item}}
	daemon, asked := startTestUrApproveUnlockDaemon(t, target, &sidecar.DaemonApprovalsUnlockReply{Approved: true})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	for _, c := range []struct {
		arguments []string
		decision  string
		key       bool
	}{{[]string{"--deny"}, "deny", false}, {nil, "approve", true}} {
		tty := &testTty{lines: []string{"y"}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		target.requestDecisions = nil
		if code := cli.main(t.Context(), append([]string{"ur", "approve", item.ApprovalId.String()}, c.arguments...)); code != urExitOk {
			t.Fatalf("%s: exit %d: %q %q", c.decision, code, stdout.String(), stderr.String())
		}
		if len(target.requestDecisions) != 1 || !strings.HasPrefix(target.requestDecisions[0], item.ApprovalId.String()+" "+c.decision) || len(*asked) != 0 {
			t.Errorf("%s: decided %v, %d unlocks asked", c.decision, target.requestDecisions, len(*asked))
		}
		if printed := tty.written.String(); !strings.Contains(printed, c.decision+" it?") || strings.Contains(printed, "presence key") != c.key {
			t.Errorf("%s: the terminal showed:\n%s", c.decision, printed)
		}
	}
}

// A refusal approves nothing and says why and, where there is a way, what to do.
func TestUrApproveSaysWhyTheUnlockApprovedNothing(t *testing.T) {
	item := testUrDnsRequestItem(t, "")
	item.Channel, item.Review, item.Code = sidecar.ApprovalChannelUnlock, "a synthetic review", "7F3KQM"
	for _, reason := range []sidecar.PersonUnlockReason{
		sidecar.ApprovalsUnlockGone, sidecar.ApprovalsUnlockNotOwn, sidecar.ApprovalsUnlockNotSingle, sidecar.ApprovalsUnlockPolicy, sidecar.ApprovalsUnlockUnshown,
		sidecar.PersonUnlockDeclined, sidecar.PersonUnlockTimedOut, sidecar.PersonUnlockOtherAsked, sidecar.PersonUnlockStillOpen,
		sidecar.PersonUnlockTooMany, sidecar.PersonUnlockEnded, sidecar.PersonUnlockChanged, sidecar.PersonUnlockNoDisplay, sidecar.PersonUnlockNoAgent,
		sidecar.PersonUnlockNotSetUp, sidecar.PersonUnlockNotInstalled, sidecar.PersonUnlockNeverAsks, sidecar.PersonUnlockUnsupported,
		sidecar.PersonUnlockFailed, sidecar.PersonUnlockKeysLost, sidecar.PersonUnlockNoKey, sidecar.PersonUnlockKeyLocked,
	} {
		words := urApproveRefusalWords(&sidecar.DaemonApprovalsUnlockReply{Refused: reason})
		if words == string(reason) || words == "" {
			t.Errorf("%s has no words", reason)
		}
		for _, login := range []string{"password is shown", "showed nothing", "shows nothing", "login"} {
			if strings.Contains(words, login) {
				t.Errorf("%s speaks of a saved login: %s", reason, words)
			}
		}
	}
	lost := &sidecar.Id{0x51}
	if words := urApproveRefusalWords(&sidecar.DaemonApprovalsUnlockReply{Refused: sidecar.PersonUnlockKeysLost, LostNetworkId: lost}); !strings.Contains(words, "network "+lost.String()+" ") {
		t.Errorf("the lost network is not named: %s", words)
	}
	target := &testUrRequestsTarget{requests: []*sidecar.SidecarRequestItem{item}}
	daemon, asked := startTestUrApproveUnlockDaemon(t, target, &sidecar.DaemonApprovalsUnlockReply{Refused: sidecar.PersonUnlockChanged})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	cli.openTty = func() (urTty, error) { return &testTty{}, nil }
	if code := cli.main(t.Context(), []string{"ur", "approve", item.ApprovalId.String()}); code != urExitFailed || len(*asked) != 1 ||
		!strings.Contains(stderr.String(), "nothing was approved: the request changed after it was shown") || strings.Contains(stdout.String(), "approve") {
		t.Errorf("exit %d, %d asked: %q %q", code, len(*asked), stdout.String(), stderr.String())
	}
}

// A message with files on the unlock's channel: the terminal prints each file whole, and what it printed goes back with the
// review.
func TestUrApproveByUnlockNamesTheFilesItPrinted(t *testing.T) {
	item := testUrDnsRequestItem(t, "")
	item.Channel, item.Review, item.Code = sidecar.ApprovalChannelUnlock, "a synthetic review", "7F3KQM"
	card := sidecar.SupportFileCard{Name: "notes.txt", Type: sidecar.ApprovalFileText, Bytes: 6, Sha256: strings.Repeat("1", 64)}
	item.Files = &sidecar.SupportFileCards{Files: []*sidecar.SupportFileCard{&card}}
	target := &testUrFilesTarget{testUrRequestsTarget: testUrRequestsTarget{requests: []*sidecar.SidecarRequestItem{item}},
		files: []*sidecar.SupportFileShown{{SupportFileCard: card, Lines: []string{"step 3"}}}}
	daemon, asked := startTestUrApproveUnlockDaemon(t, target, &sidecar.DaemonApprovalsUnlockReply{Approved: true})
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(t.Context(), []string{"ur", "approve", item.ApprovalId.String()}); code != urExitOk || len(*asked) != 1 ||
		!slices.Equal((*asked)[0].FilesShown, []string{card.Sha256}) || (*asked)[0].Review != item.Review || len(target.shown) != 0 {
		t.Fatalf("exit %d, asked %+v: %s", code, *asked, stderr.String())
	}
	if !strings.Contains(tty.written.String(), "  | step 3\n") {
		t.Errorf("the terminal showed:\n%s", tty.written.String())
	}
}
