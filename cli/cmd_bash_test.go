// The native command forwards the stand-in verbatim. It never reads
// the attached session's terminal or the caller's standard input.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Test the real command registry and a synthetic control daemon.
func TestUrBashStandIn(t *testing.T) {
	command := "read < ⟦ask:text:Demo input⟧"
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: urBashMethod, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			var params sidecar.HumanBashParams
			if json.Unmarshal(call.Params, &params) != nil || params.Command != command || params.Enclave != "demo" || call.Confirmed {
				return nil, errors.New("incorrect enclave request")
			}
			return &sidecar.HumanBashResult{Stdout: "[REDACTED:demo]"}, nil
		}})
		if err != nil {
			t.Fatal(err)
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	cli.stdin = strings.NewReader("must never be read")
	if code := cli.main(t.Context(), []string{"ur", "bash", "--enclave=demo", command}); code != urExitOk || stdout.String() != "[REDACTED:demo]" {
		t.Fatalf("exit %d, %s", code, stderr)
	}
}

// A command that shows the person no dialog runs only after a yes on their
// terminal, and once. The enclave command's own status becomes ur's.
func TestUrBashConfirm(t *testing.T) {
	calls := []bool{}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: urBashMethod, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			calls = append(calls, call.Confirmed)
			if !call.Confirmed {
				return &sidecar.DaemonHumanBashReply{NeedsTerminal: true}, nil
			}
			return &sidecar.DaemonHumanBashReply{HumanBashResult: sidecar.HumanBashResult{Stdout: "out\x1b[2J", ExitCode: 7}}, nil
		}})
		if err != nil {
			t.Fatal(err)
		}
	})
	for _, answer := range []string{"no", "yes"} {
		calls = nil
		cli, stdout, _ := newTestUrCli(daemon.socketPath)
		cli.stdin = strings.NewReader("yes\n")
		cli.openTty = func() (urTty, error) { return &testTty{lines: []string{answer}}, nil }
		code := cli.main(t.Context(), []string{"ur", "bash", "--enclave", "echo hi"})
		if answer == "no" && (code == urExitOk || len(calls) != 1 || calls[0] || stdout.Len() != 0) {
			t.Fatalf("a declined command: exit %d, calls %v, %q", code, calls, stdout)
		}
		if answer == "yes" && (code != 7 || len(calls) != 2 || calls[0] || !calls[1] || strings.Contains(stdout.String(), "\x1b") || !strings.HasPrefix(stdout.String(), "out")) {
			t.Fatalf("a confirmed command: exit %d, calls %v, %q", code, calls, stdout)
		}
	}
}
