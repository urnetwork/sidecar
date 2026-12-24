package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

func TestApproveBrowserComparesSafetyAndSignsOnlyAfterTerminalYes(t *testing.T) {
	target, mailbox, network, member := sidecar.NewId(), sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	number := strings.Repeat("123456", 10)
	decisions := make(chan urBrowserAdmission, 2)
	requestedBurnerExpiry := make(chan int64, 1)
	// A retry displays the earlier deadline retained by the signer, including its millisecond component.
	retainedExpiry := time.Now().Add(59 * time.Minute).Truncate(time.Second).Add(321 * time.Millisecond).UnixMilli()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		preview := &sidecar.DaemonMethod{Name: urMethodBrowserPreview, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			var args urBrowserAdmission
			if err := decodeUrParams(call, &args); err != nil {
				return nil, err
			}
			if args.Terms.Mode == sidecar.BrowserAdmissionBurner {
				requestedBurnerExpiry <- args.Terms.NotAfterMs
				args.Terms.NotAfterMs = retainedExpiry
			}
			return &sidecar.BrowserAdmissionPreview{Terms: args.Terms, SafetyNumber: number, NetworkId: network, MemberId: member}, nil
		}}
		confirm := &sidecar.DaemonMethod{Name: urMethodBrowserConfirm, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			var args urBrowserAdmission
			if err := decodeUrParams(call, &args); err != nil {
				return nil, err
			}
			decisions <- args
			return nil, nil
		}}
		for _, method := range []*sidecar.DaemonMethod{preview, confirm} {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	page := []string{"ur", "approve", "browser", target.String()}
	cli.stdin = strings.NewReader("yes\n")
	if exit := cli.main(t.Context(), page); exit != urExitFailed || !strings.Contains(stderr.String(), "terminal") {
		t.Fatalf("no terminal: exit %d %s", exit, stderr)
	}
	for _, row := range []struct {
		argv   []string
		answer string
		mode   string
	}{
		{page, "n", sidecar.BrowserAdmissionPage}, {page, "yes", sidecar.BrowserAdmissionPage},
		{append(page, "--member-device"), "yes", sidecar.BrowserAdmissionMemberPage},
		{[]string{"ur", "approve", "burner", target.String(), mailbox.String(), "--for=1h", "--network=example"}, "yes", sidecar.BrowserAdmissionBurner},
	} {
		tty := &testTty{lines: []string{row.answer}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		before := time.Now()
		if exit := cli.main(t.Context(), row.argv); exit != urExitOk {
			t.Fatalf("exit %d: %s", exit, stderr)
		}
		screen := tty.written.String()
		if !strings.Contains(screen, target.String()) || !strings.Contains(screen, sidecar.FormatSafetyNumber(number)) {
			t.Fatalf("missing comparison: %q", screen)
		}
		if row.answer == "n" {
			if len(decisions) != 0 {
				t.Fatal("signed on decline")
			}
			continue
		}
		select {
		case args := <-decisions:
			if args.Target != target || args.Terms.Mode != row.mode || args.SafetyNumber != number || args.NetworkId != network || args.MemberId != member {
				t.Fatalf("decision: %+v", args)
			}
			if row.mode == sidecar.BrowserAdmissionBurner {
				requested := <-requestedBurnerExpiry
				if args.Network != "example" || args.Terms.MailboxId != mailbox || requested < before.Add(time.Hour).UnixMilli() || requested > time.Now().Add(time.Hour).UnixMilli() ||
					args.Terms.NotAfterMs != retainedExpiry || !strings.Contains(screen, mailbox.String()) || !strings.Contains(screen, time.UnixMilli(retainedExpiry).Format(time.RFC3339Nano)) {
					t.Fatalf("burner terms: %+v %q", args, screen)
				}
			}
			if row.mode == sidecar.BrowserAdmissionMemberPage &&
				(!strings.Contains(screen, "full member device") || !strings.Contains(screen, "The browser may clear this device's keys.")) {
				t.Fatalf("full member terms were not displayed: %q", screen)
			}
		default:
			t.Fatal("missing confirmed control call")
		}
	}
}

// The confirmed act signed its statements and api's answer to them was lost: the person hears that it is signed and goes
// again, as from the other forms of ur approve, and neither a failure nor an approval that nothing proves yet.
func TestApproveBrowserSaysASignedActGoesAgain(t *testing.T) {
	target := sidecar.NewId()
	lost := fmt.Errorf("%w: %w", sidecar.ErrSidecarActPending, errors.New("sidecar api POST /network/config/delta refused: 502"))
	results := make(chan error, 3)
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range []*sidecar.DaemonMethod{
			{Name: urMethodBrowserPreview, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				var args urBrowserAdmission
				if err := decodeUrParams(call, &args); err != nil {
					return nil, err
				}
				return &sidecar.BrowserAdmissionPreview{Terms: args.Terms, SafetyNumber: strings.Repeat("123456", 10), NetworkId: sidecar.NewId(), MemberId: sidecar.NewId()}, nil
			}},
			{Name: urMethodBrowserConfirm, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				return newUrAdmissionConfirmReply(<-results)
			}},
		} {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	for _, row := range []struct {
		err    error
		exit   int
		said   string
		unsaid string
	}{
		{err: lost, exit: urExitOk, said: "signed: the network's answer was lost", unsaid: "approved"},
		{err: nil, exit: urExitOk, said: "Browser device " + target.String() + " approved.", unsaid: "signed:"},
		{err: errors.New("the page's request ended"), exit: urExitFailed, unsaid: "approved"},
	} {
		results <- row.err
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
		exit := cli.main(t.Context(), []string{"ur", "approve", "browser", target.String()})
		if exit != row.exit || !strings.Contains(stdout.String(), row.said) || strings.Contains(stdout.String(), row.unsaid) {
			t.Fatalf("%v: exit %d, %q, %q", row.err, exit, stdout, stderr)
		}
	}
}
