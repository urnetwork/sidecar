package cli

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A daemon whose status says of each of its networks whether it needs a newer version.
func startTestUrNewerVersion(t *testing.T, needs *atomic.Bool, networkIds ...sidecar.Id) *testUrDaemon {
	t.Helper()
	return startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range []*sidecar.DaemonMethod{
			{Name: urMethodStatus, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				reply := map[string]any{"instance": "test", "key_store": "keychain"}
				networks := []map[string]any{}
				for at, networkId := range networkIds {
					network := map[string]any{"network_id": networkId, "state": "open"}
					if at == 0 && needs.Load() {
						network["update_required"], reply["update_required"] = true, true
					}
					networks = append(networks, network)
				}
				reply["networks"] = networks
				return reply, nil
			}},
			{Name: sidecar.DaemonMethodApprovalsStanding, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				return &sidecar.DaemonStandingApprovalsReply{Reading: &sidecar.StandingApprovalsReading{}}, nil
			}},
		} {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// While a network needs a newer version, ur status and ur doctor say so with the way to update, and any other command
// says it once on stderr at a terminal. Nothing is closed by it, a script reads nothing of it, and it ends with its
// cause.
func TestUrSaysThatANetworkNeedsANewerVersion(t *testing.T) {
	const line = urNewerVersionNeeds + ": ur update"
	needs := &atomic.Bool{}
	needs.Store(true)
	cli, stdout, stderr := newTestUrCli(startTestUrNewerVersion(t, needs, sidecar.NewId()).socketPath)
	// no unit of this person's
	home := t.TempDir()
	cli.unitEnv = func() (*unitEnv, error) { return &unitEnv{goos: "linux", home: home}, nil }
	terminal := true
	cli.stdoutIsTerminal = func() bool { return terminal }
	run := func(args ...string) (string, string) {
		t.Helper()
		stdout.Reset()
		stderr.Reset()
		if code := cli.main(t.Context(), append([]string{"ur"}, args...)); code != urExitOk {
			t.Fatalf("%v: exit %d: %q %q", args, code, stdout, stderr)
		}
		return stdout.String(), stderr.String()
	}
	if out, said := run("approvals", "lasting"); !strings.Contains(out, "nothing is allowed") || said != "ur: "+line+"\n" {
		t.Errorf("at a terminal: %q %q", out, said)
	}
	terminal = false
	if _, said := run("approvals", "lasting"); said != "" {
		t.Errorf("in a script: %q", said)
	}
	terminal = true
	status := &urStatusReply{}
	if err := (&urDoctor{cli: cli}).query(t.Context(), urMethodStatus, status); err != nil {
		t.Fatal(err)
	}
	if said := cli.newerVersionLine(&urStatusReply{UpdateRequired: true, InApp: true}); said != urNewerVersionNeeds+": "+urNewerVersionAppWay {
		t.Errorf("where the app runs the daemon: %q", said)
	}
	stdout.Reset()
	printUrStatus(cli, status)
	if out := stdout.String(); strings.Count(out, "  version:  "+line+"\n") != 1 {
		t.Errorf("ur status printed:\n%s", out)
	}
	found := 0
	for _, finding := range (&urDoctor{cli: cli}).identity(t.Context()) {
		if strings.HasPrefix(finding.message, "This network needs a newer version") {
			found += 1
		}
	}
	if found != 1 {
		t.Errorf("ur doctor found it %d times", found)
	}

	needs.Store(false)
	if _, said := run("approvals", "lasting"); said != "" {
		t.Errorf("once the network needs none: %q", said)
	}
}

// With several networks the line outside ur status says one of them.
func TestUrNewerVersionOfOneOfSeveral(t *testing.T) {
	needs := &atomic.Bool{}
	needs.Store(true)
	cli, _, _ := newTestUrCli(startTestUrNewerVersion(t, needs, sidecar.NewId(), sidecar.NewId()).socketPath)
	home := t.TempDir()
	cli.unitEnv = func() (*unitEnv, error) { return &unitEnv{goos: "linux", home: home}, nil }
	if line := cli.readNewerVersion(t.Context()); line != urNewerVersionOneNeeds+": ur update" {
		t.Errorf("said %q", line)
	}
}

// The full screen has the line above its pills, whole on a narrow terminal, with the prompt and the focused pill where
// they belong.
func TestUrConsoleKeepsTheNewerVersionLine(t *testing.T) {
	const line = urNewerVersionNeeds + ": ur update"
	for _, columns := range []int{100, 40} {
		size := urHarnessConsoleSize{rows: 24, columns: columns}
		frame := urHarnessConsoleFrame{focusedPill: "Model", draft: "a draft", hint: "a passing hint"}
		before := frame.layout(size, "the transcript")
		frame.newerVersion = line
		after := frame.layout(size, "the transcript")
		lines := len(urHarnessConsoleWrap(line, columns-1))
		text := strings.Join(after.rows, "\n")
		// the console wraps by cells, in a word too
		joined := func(text string) string { return strings.Join(strings.Fields(text), "") }
		if !strings.Contains(joined(text), joined(line)) || !strings.Contains(text, "a passing hint") || !strings.Contains(text, "> a draft") {
			t.Errorf("%d columns:\n%s", columns, text)
		}
		if after.cursorRow != before.cursorRow || after.cursorColumn != before.cursorColumn || after.transcriptRows != before.transcriptRows-lines ||
			after.rows[len(after.rows)-1] != before.rows[len(before.rows)-1] {
			t.Errorf("%d columns: the pills moved, the cursor from %d,%d to %d,%d", columns, before.cursorRow, before.cursorColumn, after.cursorRow, after.cursorColumn)
		}
	}
}
