// A synthetic working directory and a test control socket. The remote
// reader receives only a raw argument vector, never the working directory.
package cli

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

// GNU grep's words keep their meaning: -r searches folders and -E takes an extended pattern, where rg replaces text
// and names an encoding. A ur:// path goes to the daemon as grep's argv, and a diagnostic goes to stderr.
func TestUrGrepReadsGnuWords(t *testing.T) {
	t.Chdir(shortTestDirectory(t))
	if err := os.MkdirAll("notes", 0o700); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"notes/one.txt": "retry twice\n", "notes/two.txt": "wait\nretries\n"} {
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	requests := make(chan sidecar.RgArgs, 1)
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.DaemonMethodRg, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			var args sidecar.RgArgs
			if err := json.Unmarshal(call.Params, &args); err != nil {
				return nil, err
			}
			requests <- args
			return &sidecar.RgResult{Text: "ur://test/repo/a.go:3:retry\n"}, nil
		}})
		if err != nil {
			panic(err)
		}
	})
	cli, _, _ := newTestUrCli(daemon.socketPath)
	cases := []struct {
		words  []string
		code   int
		stdout string
		stderr string
	}{
		{words: []string{"-rn", "retry", "notes"}, stdout: "notes/one.txt:1:retry twice\n"},
		{words: []string{"-rhoE", "retr(y|ies)", "notes"}, stdout: "retry\nretries\n"},
		{words: []string{"-rl", "retr", "notes"}, stdout: "notes/one.txt\nnotes/two.txt\n"},
		{words: []string{"-c", "retry", "notes/one.txt"}, stdout: "1\n"},
		{words: []string{"-q", "retry", "notes/one.txt"}},
		{words: []string{"-r", "absent", "notes"}, code: 1},
		{words: []string{"retry", "notes"}, code: 2, stderr: "grep: notes: Is a directory\n"},
	}
	for _, c := range cases {
		stdout, stderr := &strings.Builder{}, &strings.Builder{}
		cli.stdout, cli.stderr = stdout, stderr
		if code := testUrRun(cli, append([]string{"grep"}, c.words...)...); code != c.code || stdout.String() != c.stdout || stderr.String() != c.stderr {
			t.Errorf("grep %q: exit %d, %q, %q", c.words, code, stdout, stderr)
		}
	}
	if len(requests) != 0 {
		t.Fatal("a local search reached the daemon")
	}
	stdout, stderr := &strings.Builder{}, &strings.Builder{}
	cli.stdout, cli.stderr = stdout, stderr
	argv := []string{"-rn", "retry", "ur://test/repo"}
	if code := testUrRun(cli, append([]string{"grep"}, argv...)...); code != 0 || stdout.String() != "ur://test/repo/a.go:3:retry\n" || len(requests) != 1 {
		t.Fatalf("remote %d %q %q", code, stdout, stderr)
	}
	if asked := <-requests; !asked.Grep || !slices.Equal(asked.Args, argv) {
		t.Fatalf("asked %+v", asked)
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
