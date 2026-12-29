package cli

import (
	"context"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/urhelp"
)

// Runs ur where its help may reach neither a daemon nor the terminal.
func newTestUrHelpCli(t *testing.T) (run func(args ...string) (code int, stdout string, stderr string)) {
	t.Helper()
	return func(args ...string) (int, string, string) {
		cli, stdout, stderr := newTestUrCli("")
		cli.dialDaemon = func(context.Context, string, *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
			t.Fatalf("%q looked for a daemon", args)
			return nil, nil
		}
		cli.spawnDaemon = func([]string) error {
			t.Fatalf("%q started a daemon", args)
			return nil
		}
		cli.openTty = func() (urTty, error) {
			t.Fatalf("%q asked the terminal", args)
			return nil, errUrNoTty
		}
		code := cli.main(t.Context(), append([]string{"ur"}, args...))
		return code, stdout.String(), stderr.String()
	}
}

// Every way of asking, at every level, prints that command's page on standard output.
func TestUrHelpIsAskedInEveryWay(t *testing.T) {
	run := newTestUrHelpCli(t)
	for _, row := range []struct {
		command string
		asked   []string
	}{
		{command: "", asked: []string{"-h", "--help", "-?", "--?", "help", "help -h"}},
		{command: "mail", asked: []string{"mail -h", "mail --help", "mail -?", "mail --?", "help mail", "mail help", "-h mail", "mail --json -h"}},
		{command: "mail list", asked: []string{"mail list -h", "mail list --json --help", "help mail list", "mail help list", "mail list help", "mail -? list", "mail --network plum-home list -h"}},
		{command: "mail ls", asked: []string{"mail ls -h", "mail ls inbox --limit=3 -h"}},
		{command: "tun ip", asked: []string{"tun ip -h", "tun ip auto --?", "help tun ip"}},
		{command: "evs read", asked: []string{"evs read -h", "help evs read"}},
		{command: "jobs read", asked: []string{"jobs read --help", "help jobs read"}},
		{command: "jobs", asked: []string{"jobs -h", "help jobs", "jobs help"}},
		{command: "git", asked: []string{"git -h", "git --help", "git -?", "git help", "help git", "git --network=plum-home -h"}},
		{command: "git commit", asked: []string{"git commit -h", "git commit -a --help", "git help commit", "help git commit", "git --network plum-home commit --?", "git -C lantern commit -h"}},
		{command: "jj", asked: []string{"jj -h", "jj help", "help jj"}},
		{command: "jj setup", asked: []string{"jj setup -h", "help jj setup"}},
		{command: "jj op log", asked: []string{"jj op log -h", "jj operation log --help", "help jj op log"}},
		{command: "jj status", asked: []string{"jj st -h", "help jj st"}},
		{command: "bash", asked: []string{"bash -h", "bash --network=plum-home --help", "bash --enclave -?", "help bash"}},
		{command: "ls", asked: []string{"ls -h", "ls --help", "ls /evs/lantern --help", "ls help", "help ls"}},
		{command: "cat", asked: []string{"cat -h", "help cat"}},
		{command: "grep", asked: []string{"grep -h", "grep --help", "help grep"}},
		{command: "claude", asked: []string{"claude -h", "help claude"}},
	} {
		want := ""
		if row.command == "" {
			want = urhelp.Embedded().ProgramPage(urHelpCommands())
		} else {
			words := strings.Fields(row.command)
			root := urHelpCommand(words[0])
			command, rest := root.Match(words)
			if len(rest) != 0 {
				t.Fatalf("there is no ur %s", row.command)
			}
			want = urhelp.Embedded().Page(root, command)
		}
		for _, asked := range row.asked {
			if code, stdout, stderr := run(strings.Fields(asked)...); code != urExitOk || !strings.HasPrefix(stdout, want) || stderr != "" {
				t.Errorf("ur %s: status %d, %q\n%s", asked, code, stderr, stdout)
			}
		}
	}
}

// Every command of ur and every one below it answers, whether it has its text yet or not.
func TestUrHelpOfEveryCommand(t *testing.T) {
	run := newTestUrHelpCli(t)
	for name, root := range urHelpCommands() {
		for _, command := range root.All() {
			for _, args := range [][]string{append(append([]string{}, command.Path...), "--help"), append([]string{"help"}, command.Path...)} {
				if name == "rg" {
					// with ripgrep's own text below
					continue
				}
				code, stdout, stderr := run(args...)
				if code != urExitOk || stderr != "" || !strings.HasPrefix(stdout, command.Name()) {
					t.Errorf("ur %q: status %d %q\n%s", args, code, stderr, stdout)
				}
			}
		}
	}
}

// ur rg -h has ours first, and then ripgrep's own text for its options.
func TestUrRgHelpHasRipgrepsText(t *testing.T) {
	t.Chdir(t.TempDir())
	run := newTestUrHelpCli(t)
	for _, args := range [][]string{{"rg", "-h"}, {"rg", "--help"}, {"rg", "-?"}, {"help", "rg"}} {
		code, stdout, stderr := run(args...)
		if code != urExitOk || stderr != "" || !strings.HasPrefix(stdout, "ur rg: ") || !strings.Contains(stdout, "-F, --fixed-strings") {
			t.Errorf("ur %q: status %d %q\n%s", args, code, stderr, stdout)
		}
	}
}

// Words that belong to what is run ask ur for nothing.
func TestUrHelpLeavesOthersWords(t *testing.T) {
	cli, _, _ := newTestUrCli("")
	for _, line := range []string{
		"bash -c -h", "bash -- -h", "bash ls\t-h", "bash help", "bash script.sh -h", "ls -l -h", "grep -h TODO ur://plum-home/lantern",
		"claude mcp --help", "claude help", "rg help", "rg TODO -h", "search help", "agents help", "git commit -m -h", "git add -- -h",
		"gateway run codex -- codex --help", "mail read help",
	} {
		args := strings.Split(line, " ")
		if command, asked := cli.helpAsked(args); asked {
			t.Errorf("ur %q asks for the help of %q", args, command)
		}
	}
}

// A wrong use is one line of what is wrong, the usage of the nearest command and how to ask, all on standard error.
func TestUrWrongUseNamesTheNearest(t *testing.T) {
	run := newTestUrHelpCli(t)
	for _, row := range []struct {
		args  string
		first string
		has   string
	}{
		{args: "mial", first: `ur has no command "mial": did you mean ur mail?`, has: "ur -h lists every command"},
		{args: "mial -h", first: `ur has no command "mial": did you mean ur mail?`, has: "ur -h lists every command"},
		{args: "help mial", first: `ur has no command "mial": did you mean ur mail?`, has: "ur -h lists every command"},
		{args: "xyzzy", first: `ur has no command "xyzzy"`, has: "ur -h lists every command"},
		{args: "mail serach invoice", first: `ur mail has no command "serach": did you mean ur mail search?`, has: "ur mail -h tells more"},
		{args: "mail serach -h", first: `ur mail has no command "serach": did you mean ur mail search?`, has: "ur mail -h tells more"},
		{args: "mail", first: "ur mail needs one of its commands: enable, ", has: "Usage:\n  ur mail <command>\n"},
		{args: "mail read", first: "ur mail read needs <message>", has: "Usage:\n  ur mail read <message> [--json] [--network=<net>]\n\nur mail read -h tells more\n"},
		{args: "mail ls --limt=3", first: "ur mail ls has no option --limt: did you mean --limit?", has: "ur mail ls -h tells more"},
		{args: "tun up", first: `ur tun has no command "up"`, has: "ur tun -h tells more"},
		{args: "jobs raed", first: `ur jobs has no command "raed": did you mean ur jobs read?`, has: "ur jobs -h tells more"},
		{args: "help git blame", first: "git: 'blame' is not supported by ur git"},
	} {
		code, stdout, stderr := run(strings.Fields(row.args)...)
		first, _, _ := strings.Cut(stderr, "\n")
		if code != urExitUsage || stdout != "" || !strings.HasPrefix(first, row.first) || !strings.Contains(stderr, row.has) {
			t.Errorf("ur %s: status %d %q\n%s", row.args, code, stdout, stderr)
		}
	}
}

// ur by itself is the console where both ends are a terminal, and its help anywhere else, never MCP.
func TestUrAloneOffATerminalIsHelp(t *testing.T) {
	want := urhelp.Embedded().ProgramPage(urHelpCommands())
	for _, row := range []struct{ stdin, stdout bool }{{}, {stdin: true}, {stdout: true}} {
		cli, stdout, stderr := newTestUrCli("")
		cli.stdinIsTerminal, cli.stdoutIsTerminal = func() bool { return row.stdin }, func() bool { return row.stdout }
		cli.dialDaemon = func(context.Context, string, *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
			t.Fatal("looked for a daemon")
			return nil, nil
		}
		if code := cli.main(t.Context(), []string{"ur"}); code != urExitOk || stdout.String() != want || stderr.Len() != 0 {
			t.Errorf("%+v: status %d %q\n%s", row, code, stderr, stdout)
		}
	}
}

// An agent in a run reads the same text, with the usage it has there.
func TestUrHelpForAnAgentInARun(t *testing.T) {
	said := urAgentCommandText([]string{"mail", "list"}, "ur mail list [--unread] [--alias <address>]")
	if !strings.HasPrefix(said, "ur mail list: ") || !strings.Contains(said, "Usage:\n  ur mail list [--unread] [--alias=<address>]\n") ||
		!strings.Contains(said, "\n  --unread ") || strings.Contains(said, "--json") || strings.Contains(said, "--network") {
		t.Errorf("the text:\n%s", said)
	}
	if said := urAgentCommandText([]string{"no", "such"}, "ur no such"); said != "" {
		t.Errorf("a command with no text: %q", said)
	}
	settings := newUrDaemonSettings("test", nil, "")
	if settings.Harness.CommandText == nil {
		t.Error("the daemon's agents have the usage lines alone")
	}
}
