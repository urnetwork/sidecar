// A synthetic working directory and a test control socket. The remote
// reader receives only a raw argument vector, never the working directory.
package main

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Local searches stay local. The remote path keeps --, repeated flags,
// exit status and line breaks, while terminal mode strips controls.
func TestUrRgLocalAndRemote(t *testing.T) {
	dir := shortTestDirectory(t)
	t.Chdir(dir)
	if err := os.WriteFile("one.txt", []byte("needle\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	requests := make(chan sidecar.RgArgs, 1)
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.DaemonMethodRg, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			var args sidecar.RgArgs
			if err := json.Unmarshal(call.Params, &args); err != nil {
				return nil, err
			}
			requests <- args
			return &sidecar.RgResult{Text: "red\x1b[31m\nnext\n", Errors: "rg: ur://test/repo: no such file\x1b[31m\n", ExitCode: 1}, nil
		}})
		if err != nil {
			panic(err)
		}
	})
	cli, _, _ := newTestUrCli(daemon.socketPath)
	stdout, stderr := &strings.Builder{}, &strings.Builder{}
	cli.stdout, cli.stderr = stdout, stderr
	cli.stdoutIsTerminal = func() bool { return true }
	if code := testUrRun(cli, "rg", "-n", "needle", "one.txt"); code != 0 || stdout.String() != "1:needle\n" || len(requests) != 0 {
		t.Fatalf("local %d %q %q", code, stdout, stderr)
	}
	stdout.Reset()
	stderr.Reset()
	// as rg: a diagnostic goes to stderr, and what was found to stdout
	if code := testUrRun(cli, "rg", "-n", "needle", "one.txt", "absent.txt"); code != 2 || stdout.String() != "one.txt:1:needle\n" ||
		!strings.HasPrefix(stderr.String(), "rg: absent.txt: ") || len(requests) != 0 {
		t.Fatalf("an absent file %d %q %q", code, stdout, stderr)
	}
	stdout.Reset()
	stderr.Reset()
	argv := []string{"-e", "one", "-e", "two", "--", "ur://test/repo"}
	if code := testUrRun(cli, append([]string{"rg"}, argv...)...); code != 1 || stdout.String() != "red[31m\nnext\n" ||
		stderr.String() != "rg: ur://test/repo: no such file[31m\n" || len(requests) != 1 {
		t.Fatalf("remote %d %q %q", code, stdout, stderr)
	}
	if got := (<-requests).Args; !slices.Equal(got, argv) {
		t.Fatalf("argv %q", got)
	}
	argv = []string{"-Hob", "--column", "note", "ur://test/repo"}
	if code := testUrRun(cli, append([]string{"rg"}, argv...)...); code != 1 || len(requests) != 1 {
		t.Fatalf("metadata forwarding %d, %q", code, stderr)
	}
	if got := (<-requests).Args; !slices.Equal(got, argv) {
		t.Fatalf("metadata argv %q", got)
	}
}

// Raw escapes survive docopt and the control socket.
func TestUrSearchRegex(t *testing.T) {
	fake, cli, _, stderr := testUrSearchWorld(t, false)
	const pattern = "note[- ]\\d+"
	if code := testUrRun(cli, "search", "--regex", pattern); code != urExitOk {
		t.Fatalf("exit %d %q", code, stderr)
	}
	asked := testUrSearchParams[urSearchParams](t, fake, sidecar.DaemonMethodSearch)
	if len(asked) != 1 || !asked[0].Regex || asked[0].Query != pattern {
		t.Fatalf("args %+v", asked)
	}
}
