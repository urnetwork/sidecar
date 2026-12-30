// ur setup's own words: what it refuses, and where it finds an instance signed in.
package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A daemon target whose status names the networks it is signed in to.
type testUrSetupTarget struct {
	testUrDaemonTarget
	networks []urNetworkStatus
}

func (self *testUrSetupTarget) networkStatuses() []urNetworkStatus { return self.networks }

func (self *testUrSetupTarget) localListeners() []sidecar.DaemonLocalListenerStatus { return nil }

// An option of ur install's is refused with where it belongs, before any step runs.
func TestSetupRefusesInstallOptions(t *testing.T) {
	const install = "ur setup takes no install options; run ur install with them afterward.\n"
	const yes = "ur setup takes no --yes; run ur install --all --yes yourself afterward.\n"
	for _, row := range []struct {
		args []string
		want string
	}{
		{args: []string{"--gateway"}, want: install},
		{args: []string{"--gateway", "--default"}, want: install},
		{args: []string{"--project"}, want: install},
		{args: []string{"--network=home"}, want: install},
		{args: []string{"--invite=synthetic-invite", "--all"}, want: install},
		{args: []string{"--yes"}, want: yes},
		{args: []string{"--all", "--yes"}, want: yes},
	} {
		cli, tty, _, state, _ := testInstallBatch(t)
		cli.login = func(context.Context, *urCli, *urLoginInvite) (string, func(), error) {
			t.Fatalf("setup %v reached the sign-in", row.args)
			return "", nil, nil
		}
		code := cli.main(t.Context(), append([]string{"ur", "setup"}, row.args...))
		if said := cli.stderr.(*bytes.Buffer).String(); code != urExitUsage || said != row.want || tty.written.Len() != 0 {
			t.Fatalf("setup %v: exit %d, %q, %q", row.args, code, said, tty.written.String())
		}
		if entries, err := os.ReadDir(state); err != nil || len(entries) != 0 {
			t.Fatalf("setup %v wrote state: %v %v", row.args, entries, err)
		}
	}
}

// A failed step ends setup with that step's own words and exit code, and ur doctor beside them in one readable line.
func TestSetupNamesDoctorBesideAStepsOwnWords(t *testing.T) {
	declined := errors.New("the sign-in was declined")
	harness := errors.New("codex failed: the fixture. Fix it, then ur install codex, or run ur doctor.")
	noTerminal := errors.New("No terminal for the checklist: name the harnesses, or use --all --yes.")
	for _, row := range []struct {
		step string
		err  error
		want string
	}{
		{step: "login", err: declined, want: "ur setup: ur login: the sign-in was declined, or run ur doctor\n"},
		{step: "install", err: noTerminal, want: "ur setup: ur install: No terminal for the checklist: name the harnesses, or use --all --yes. Or run ur doctor.\n"},
		{step: "install", err: harness, want: "ur setup: ur install: codex failed: the fixture. Fix it, then ur install codex, or run ur doctor.\n"},
		{step: "install", err: &urExitError{code: urExitInterrupted, err: declined}, want: "ur setup: ur install: the sign-in was declined, or run ur doctor\n"},
	} {
		cli, _, _, _, _ := testInstallBatch(t)
		failed := urSetupStepFailed(row.step, row.err)
		code := urExitFailed
		var exit *urExitError
		if errors.As(row.err, &exit) {
			code = exit.code
		}
		if got := cli.commandExit("setup", failed); got != code || cli.stderr.(*bytes.Buffer).String() != row.want {
			t.Fatalf("a failed %s: exit %d, %q, not %d and %q", row.step, got, cli.stderr, code, row.want)
		}
	}
}

// An auto-spawned daemon ends when it is idle. An instance that was signed in is still found signed in: setup starts
// its daemon to ask, and signs in nowhere again. Of a fresh instance setup asks nothing: its login does, whether the app
// of this computer is there (cmd_login_app.go), and that starts the one daemon.
func TestSetupFindsAnIdleInstanceSignedIn(t *testing.T) {
	const label = "k7q2m9"
	networkId, sidecarId := sidecar.NewId(), sidecar.NewId()
	for _, ran := range []bool{true, false} {
		cli, tty, _, state, _ := testInstallBatch(t)
		if ran {
			testInstallFile(t, filepath.Join(state, "sidecar.json"), "{}", 0o600)
		}
		socketPath := filepath.Join(shortTestDirectory(t), "none")
		cli.socketPath = func(string) (string, error) { return socketPath, nil }
		spawned, spawnedByLogin := 0, false
		cli.spawnDaemon = func([]string) error {
			spawned++
			spawnedByLogin = strings.Contains(tty.written.String(), "Step 1 of 2: ur login\n")
			daemon := startTestControlDaemon(t, &testUrSetupTarget{networks: []urNetworkStatus{{NetworkId: networkId, Name: label, SidecarId: &sidecarId}}}, nil)
			socketPath = daemon.socketPath
			return nil
		}
		asked := false
		cli.login = func(context.Context, *urCli, *urLoginInvite) (string, func(), error) {
			asked = true
			return "", nil, errors.New("the fixture signs in nobody")
		}
		// the socket's path is read once a call, so the spawned daemon is found by the dial
		dial := cli.dialDaemon
		cli.dialDaemon = func(ctx context.Context, _ string, hello *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
			return dial(ctx, socketPath, hello)
		}
		code := cli.main(t.Context(), []string{"ur", "setup"})
		skipped := strings.Contains(tty.written.String(), "already signed in to "+label+" on ")
		if spawned != 1 || spawnedByLogin == ran || ran && (code != 0 || asked || !skipped) || !ran && (code == 0 || !asked || skipped) {
			t.Fatalf("an instance that ran before (%t): exit %d, %d daemons started, by ur login %t, sign-in asked %t: %s%s", ran, code, spawned, spawnedByLogin, asked,
				tty.written.String(), cli.stderr)
		}
	}
}
