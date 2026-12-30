// What ur's searches say of what is near, at a terminal and in a pipe.
package cli

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// What is near a search in vain is for a person's eyes: it stands on a terminal's standard error, and a pipe neither gets
// it nor asks for it. What was found, and the exit code, are the same in both.
func TestUrSearchesSayWhatIsNearAtATerminalAlone(t *testing.T) {
	t.Chdir(shortTestDirectory(t))
	if err := os.WriteFile("one.txt", []byte("- rope from Orin\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.DaemonMethodSearch, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := struct {
				Near bool `json:"near"`
			}{}
			if err := json.Unmarshal(call.Params, &params); err != nil {
				return nil, err
			}
			out := &sidecar.SearchToolResult{Status: sidecar.SearchToolStatus{Complete: true}}
			if params.Near {
				out.Near = "Nothing holds \"rope Oren\".\n  orin\x1b[31m  1 of 2 words"
			}
			return out, nil
		}})
		if err != nil {
			panic(err)
		}
		err = daemon.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.DaemonMethodFind, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := struct {
				Near bool `json:"near"`
			}{}
			if err := json.Unmarshal(call.Params, &params); err != nil {
				return nil, err
			}
			out := &sidecar.FileFindResult{}
			if params.Near {
				out.Near = "No name fits \"Oren\".\n  orin\x1b[31m  in 1 name"
			}
			return out, nil
		}})
		if err != nil {
			panic(err)
		}
	})
	for _, isTerminal := range []bool{true, false} {
		for _, args := range [][]string{{"rg", "Oren", "one.txt"}, {"grep", "Oren", "one.txt"}, {"find", "Oren"},
			{"search", "rope Oren"}, {"search", "--format", "json", "rope Oren"}} {
			cli, _, _ := newTestUrCli(daemon.socketPath)
			stdout, stderr := &strings.Builder{}, &strings.Builder{}
			cli.stdout, cli.stderr, cli.stdoutIsTerminal = stdout, stderr, func() bool { return isTerminal }
			want := 1
			if args[0] == "find" {
				want = 0
			}
			code := testUrRun(cli, args...)
			if args[0] != "search" && stdout.String() != "" {
				t.Errorf("%q printed %q", args, stdout)
			}
			if code != want || strings.Contains(stdout.String(), "orin") || strings.Contains(stderr.String(), "orin") != isTerminal || strings.Contains(stderr.String(), "\x1b") {
				t.Errorf("%q at a terminal, %t: %d %q %q", args, isTerminal, code, stdout, stderr)
			}
		}
	}
}
