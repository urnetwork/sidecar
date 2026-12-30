package cli

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// What goes with every command may stand before it, and an option between an agent's command's two words. All else stays
// as it was given.
func TestUrCommandFirst(t *testing.T) {
	for given, want := range map[string]string{
		"--json mail list":                        "mail list --json",
		"--network plum-home mail ls":             "mail --network plum-home ls",
		"--network=plum-home git status":          "git --network=plum-home status",
		"--network plum-home help mail":           "help mail",
		"--json -h":                               "-h",
		"mail --json list --unread":               "mail list --json --unread",
		"mail --network list list":                "mail list --network list",
		"evs --json read ur://plum-home/a/b.md":   "evs read --json ur://plum-home/a/b.md",
		"mail --json ls":                          "mail --json ls",
		"mail list --json":                        "mail list --json",
		"mail -- list":                            "mail -- list",
		"--network plum-home":                     "--network plum-home",
		"--plain mail ls":                         "--plain mail ls",
		"-- mail ls":                              "-- mail ls",
		"bash --network plum-home echo mail list": "bash --network plum-home echo mail list",
	} {
		if words := urCommandFirst(strings.Fields(given)); !slices.Equal(words, strings.Fields(want)) {
			t.Errorf("ur %s is ur %s, not ur %s", given, strings.Join(words, " "), want)
		}
	}
}

// Words that an agent's command doesn't take are a wrong use as any other, and another refusal is told as it came.
func TestUrHarnessCommandWrongUse(t *testing.T) {
	for _, row := range []struct {
		refusal string
		says    string
		code    int
	}{
		{refusal: "Usage: ur mail list [--unread]", says: "ur mail list has no option --unraed: did you mean --unread?\n\nUsage:\n  ur mail list ", code: urExitUsage},
		{refusal: "mail is off", says: "ur mail: mail is off\n", code: urExitFailed},
	} {
		daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
			if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.HarnessDaemonMethodCommand, Handler: func(context.Context, *sidecar.DaemonCall) (any, error) {
				return nil, errors.New(row.refusal)
			}}); err != nil {
				t.Fatal(err)
			}
		})
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		if code := testUrRun(cli, "mail", "list", "--unraed"); code != row.code || stdout.Len() != 0 || !strings.HasPrefix(stderr.String(), row.says) {
			t.Errorf("%s: status %d, printed %q, said %q", row.refusal, code, stdout, stderr)
		}
	}
}
