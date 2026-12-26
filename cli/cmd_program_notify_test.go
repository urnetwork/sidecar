package cli

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// ur program notify reads the switch with --status, and turns it as the person's act: refused unconfirmed under a
// harness, asked on the terminal, then called confirmed, as ur program favorite is.
func TestUrProgramNotifyIsPersonsAct(t *testing.T) {
	type call struct {
		confirmed bool
		notify    *bool
	}
	calls := []call{}
	stored := false
	directory := shortTestDirectory(t)
	started := startTestUrDaemon(t, directory, func(daemon *sidecar.Daemon) {
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.DaemonMethodProgramNotify,
			Handler: func(ctx context.Context, daemonCall *sidecar.DaemonCall) (any, error) {
				params := &sidecar.DaemonProgramNotifyParams{}
				if err := json.Unmarshal(daemonCall.Params, params); err != nil {
					return nil, err
				}
				calls = append(calls, call{confirmed: daemonCall.Confirmed, notify: params.Notify})
				if params.Notify != nil {
					if !daemonCall.Confirmed {
						return nil, sidecar.ErrProgramPersonAct
					}
					stored = *params.Notify
				}
				return &sidecar.DaemonProgramNotifyReply{Notify: stored}, nil
			}}); err != nil {
			t.Fatal(err)
		}
	})
	cli, stdout, stderr := newTestUrCli(started.socketPath)
	program := sidecar.NewId().String()

	if code := cli.main(t.Context(), []string{"ur", "program", "notify", program, "--status"}); code != urExitOk ||
		stdout.String() != "You won't be told when program "+program+" finishes on this device.\n" ||
		len(calls) != 1 || calls[0].notify != nil || calls[0].confirmed {
		t.Fatalf("--status: exit %d, stdout %q, stderr %q, calls %+v", code, stdout.String(), stderr.String(), calls)
	}
	stdout.Reset()
	tty := &testTty{lines: []string{"n"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(t.Context(), []string{"ur", "program", "notify", program}); code != urExitOk ||
		stdout.String() != "Nothing changed.\n" || len(calls) != 2 || stored ||
		!strings.Contains(tty.written.String(), "Tell you when program "+program+" finishes?") {
		t.Fatalf("a no on the terminal: exit %d, stdout %q, stderr %q, calls %+v", code, stdout.String(), stderr.String(), calls)
	}
	stdout.Reset()
	tty.lines = []string{"y"}
	if code := cli.main(t.Context(), []string{"ur", "program", "notify", program}); code != urExitOk ||
		stdout.String() != "You'll be told when program "+program+" finishes on this device: by the URnetwork app where it runs, else under your next ur command and in ur status.\n" || !stored ||
		!slices.EqualFunc(calls[2:], []bool{false, true}, func(made call, confirmed bool) bool {
			return made.confirmed == confirmed && made.notify != nil && *made.notify
		}) {
		t.Fatalf("a yes on the terminal: exit %d, stdout %q, stderr %q, calls %+v", code, stdout.String(), stderr.String(), calls)
	}
	stdout.Reset()
	tty.lines = []string{"y"}
	if code := cli.main(t.Context(), []string{"ur", "program", "notify", program, "--off"}); code != urExitOk ||
		stdout.String() != "You won't be told when program "+program+" finishes on this device.\n" || stored ||
		!strings.Contains(tty.written.String(), "Stop telling you when program "+program+" finishes?") {
		t.Fatalf("--off: exit %d, stdout %q, stderr %q, calls %+v", code, stdout.String(), stderr.String(), calls)
	}
	stdout.Reset()
	cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal in this test") }
	if code := cli.main(t.Context(), []string{"ur", "program", "notify", program}); code == urExitOk || stdout.Len() != 0 || stored {
		t.Fatalf("no terminal: exit %d, stdout %q, calls %+v", code, stdout.String(), calls)
	}
	stdout.Reset()
	stderr.Reset()
	if code := cli.main(t.Context(), []string{"ur", "program", "notify", program, "--off", "--status"}); code != urExitUsage {
		t.Fatalf("--off with --status: exit %d, stderr %q", code, stderr.String())
	}
}
