// ur setup's own words: what it refuses, and where it finds an instance signed in.
package main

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
		cli.login = func(context.Context, *urCli, string) (string, func(), error) {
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

// An auto-spawned daemon ends when it is idle. An instance that was signed in is still found signed in: setup starts
// its daemon to ask, and signs in nowhere again. A fresh instance starts none to ask.
func TestSetupFindsAnIdleInstanceSignedIn(t *testing.T) {
	networkId, sidecarId := sidecar.NewId(), sidecar.NewId()
	for _, ran := range []bool{true, false} {
		cli, tty, _, state, _ := testInstallBatch(t)
		if ran {
			testInstallFile(t, filepath.Join(state, "sidecar.json"), "{}", 0o600)
		}
		socketPath := filepath.Join(shortTestDirectory(t), "none")
		cli.socketPath = func(string) (string, error) { return socketPath, nil }
		spawned := 0
		cli.spawnDaemon = func([]string) error {
			spawned++
			daemon := startTestControlDaemon(t, &testUrSetupTarget{networks: []urNetworkStatus{{NetworkId: networkId, SidecarId: &sidecarId}}}, nil)
			socketPath = daemon.socketPath
			return nil
		}
		asked := false
		cli.login = func(context.Context, *urCli, string) (string, func(), error) {
			asked = true
			return "", nil, errors.New("the fixture signs in nobody")
		}
		// the socket's path is read once a call, so the spawned daemon is found by the dial
		dial := cli.dialDaemon
		cli.dialDaemon = func(ctx context.Context, _ string, hello *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
			return dial(ctx, socketPath, hello)
		}
		code := cli.main(t.Context(), []string{"ur", "setup"})
		skipped := strings.Contains(tty.written.String(), "already signed in to "+networkId.String()+" on ")
		if ran && (code != 0 || spawned != 1 || asked || !skipped) || !ran && (code == 0 || spawned != 0 || !asked || skipped) {
			t.Fatalf("an instance that ran before (%t): exit %d, %d daemons started, sign-in asked %t: %s%s", ran, code, spawned, asked, tty.written.String(), cli.stderr)
		}
	}
}
