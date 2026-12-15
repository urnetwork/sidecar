// Gateway uninstall tests through the CLI parser, the sealed removal plan and local daemon control.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// Checks the gateway-only command's usage and rejects unsupported forms before loading the installation.
func TestUninstallGatewayUsage(t *testing.T) {
	for _, test := range []struct {
		name     string
		args     []string
		wantExit int
	}{
		{name: "help", args: []string{"--help"}, wantExit: urExitOk},
		{name: "bare", wantExit: urExitUsage},
		{name: "plain", args: []string{"codex"}, wantExit: urExitUsage},
		{name: "project", args: []string{"codex", "--gateway", "--project"}, wantExit: urExitUsage},
	} {
		cli, stdout, stderr := newTestUrCli("")
		cli.stateDirectory = func(string) (string, error) {
			t.Errorf("%s opened the installation", test.name)
			return "", errors.New("unexpected state read")
		}
		if code := cli.main(t.Context(), append([]string{"ur", "uninstall"}, test.args...)); code != test.wantExit {
			t.Errorf("%s: exit %d, want %d: %s", test.name, code, test.wantExit, stderr)
		}
		if !strings.Contains(stdout.String()+stderr.String(), "ur uninstall <harness> --gateway") {
			t.Errorf("%s: gateway usage missing: %s%s", test.name, stdout, stderr)
		}
	}
}

// Leaves the installation untouched when consent is refused or the terminal cannot be opened.
func TestUninstallGatewayRequiresTerminalConsent(t *testing.T) {
	for _, test := range []struct {
		name     string
		terminal bool
		wantExit int
	}{
		{name: "declined", terminal: true, wantExit: urExitOk},
		{name: "no terminal", wantExit: urExitFailed},
	} {
		fixture := newTestGatewayUninstall(t)
		config := readTestGatewayUninstallFile(t, fixture.configPath)
		profile := readTestGatewayUninstallFile(t, fixture.profilePath)
		seal := readTestGatewayUninstallFile(t, fixture.sealPath)
		tty := &testTty{lines: []string{"n"}}
		fixture.cli.stdout = tty
		fixture.cli.stdin = strings.NewReader("yes\n")
		if test.terminal {
			fixture.cli.openTty = func() (urTty, error) { return tty, nil }
		}
		fixture.cli.socketPath = func(string) (string, error) {
			t.Errorf("%s looked for a daemon", test.name)
			return "", errors.New("unexpected daemon lookup")
		}
		args := []string{"ur", "--instance=test", "uninstall", "codex", "--gateway"}
		if code := fixture.cli.main(t.Context(), args); code != test.wantExit {
			t.Errorf("%s: exit %d, want %d: %s", test.name, code, test.wantExit, fixture.stderr)
		}
		output := tty.written.String()
		if test.terminal {
			diffAt := strings.Index(output, "+++ /dev/null")
			promptAt := strings.Index(output, "[y/N]")
			if diffAt < 0 || promptAt < diffAt || strings.Count(output, "[y/N]") != 1 ||
				!strings.Contains(output, "nothing changed") {
				t.Errorf("%s: expected the diff and one declined confirmation: %s", test.name, output)
			}
		} else if !strings.Contains(fixture.stderr.String(), errUrNoTty.Error()) {
			t.Errorf("%s: missing terminal refusal: %s", test.name, fixture.stderr)
		}
		if got := readTestGatewayUninstallFile(t, fixture.configPath); !bytes.Equal(got, config) {
			t.Errorf("%s changed config", test.name)
		}
		if got := readTestGatewayUninstallFile(t, fixture.profilePath); !bytes.Equal(got, profile) {
			t.Errorf("%s changed the gateway profile", test.name)
		}
		if got := readTestGatewayUninstallFile(t, fixture.sealPath); !bytes.Equal(got, seal) {
			t.Errorf("%s changed the seal", test.name)
		}
	}
}

// Restores a real installation through both entry points when the instance has no daemon.
func TestUninstallGatewayRestoresWithoutStartingDaemon(t *testing.T) {
	for _, args := range [][]string{
		{"uninstall", "codex", "--gateway"},
		{"uninstall-harness", "codex"},
	} {
		fixture := newTestGatewayUninstall(t)
		fixture.cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
		dials := 0
		fixture.cli.dialDaemon = func(context.Context, string, *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
			dials++
			return nil, errors.New("the fixture has no daemon")
		}
		if code := fixture.cli.main(t.Context(), append([]string{"ur", "--instance=test"}, args...)); code != urExitOk {
			t.Errorf("%s: exit %d: %s", args[0], code, fixture.stderr)
			continue
		}
		output := fixture.stdout.String()
		if dials != 1 || !strings.Contains(output, "none was revoked") ||
			!strings.Contains(output, "ur gateway grants revoke <grant>") {
			t.Errorf("%s dialed %d times and printed %q", args[0], dials, fixture.stdout)
		}
		if got := readTestGatewayUninstallFile(t, fixture.configPath); !bytes.Equal(got, fixture.plainConfig) {
			t.Errorf("%s did not restore config byte for byte: %s", args[0], got)
		}
		if _, err := os.Stat(fixture.profilePath); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s did not remove the gateway profile: %v", args[0], err)
		}
		var seal mcp.HarnessSeal
		if err := json.Unmarshal(readTestGatewayUninstallFile(t, fixture.sealPath), &seal); err != nil ||
			seal.Gateway != nil || seal.Harness != "codex" {
			t.Errorf("%s: remaining seal gateway=%v, harness=%q, err=%v", args[0], seal.Gateway, seal.Harness, err)
		}
	}
}

// Exercises the daemon control protocol and checks the network, harness and agent filters.
func TestUninstallGatewayRevokesOnlyTheSealedGrant(t *testing.T) {
	fixture := newTestGatewayUninstall(t)
	fixture.cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	view := func(networkId sidecar.Id, harness string, agent string) *sidecar.GatewayGrantView {
		return &sidecar.GatewayGrantView{
			NetworkId: networkId,
			Grant:     &sidecar.GatewayGrant{GrantId: sidecar.NewId(), Harness: harness, AgentLabel: agent},
		}
	}
	match := view(fixture.networkId, "codex", "release-bot")
	grants := &testUrGrantsMethod{reply: &sidecar.GatewayGrantsReply{Grants: []*sidecar.GatewayGrantView{
		view(sidecar.NewId(), "codex", "release-bot"),
		view(fixture.networkId, "codex", "another-agent"),
		view(fixture.networkId, "claude-code", "release-bot"),
		nil,
		match,
	}}}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.RegisterMethod(grants.method()); err != nil {
			t.Fatal(err)
		}
	})
	fixture.cli.socketPath = func(instance string) (string, error) {
		if instance != "test" {
			t.Errorf("looking for daemon instance %q, want test", instance)
		}
		return daemon.socketPath, nil
	}
	args := []string{"ur", "uninstall", "codex", "--gateway", "--instance", "test"}
	if code := fixture.cli.main(t.Context(), args); code != urExitOk {
		t.Fatalf("exit %d: %s", code, fixture.stderr)
	}
	grants.stateLock.Lock()
	defer grants.stateLock.Unlock()
	if len(grants.asked) != 2 {
		t.Fatalf("expected a list and one revoke: %+v", grants.asked)
	}
	list, revoke := grants.asked[0], grants.asked[1]
	if list.Action != sidecar.GatewayGrantsActionList || list.Network != fixture.networkId.String() {
		t.Errorf("listed outside the sealed network: %+v", list)
	}
	if revoke.Action != sidecar.GatewayGrantsActionRevoke || revoke.GrantId == nil ||
		*revoke.GrantId != match.Grant.GrantId {
		t.Errorf("revoked outside the sealed installation: %+v", revoke)
	}
	if !strings.Contains(fixture.stdout.String(), match.Grant.GrantId.String()+" and its tokens") {
		t.Errorf("missing revocation receipt: %s", fixture.stdout)
	}
}

// A temporary Codex installation and the CLI that opens it.
type testGatewayUninstallFixture struct {
	cli         *urCli
	stdout      *bytes.Buffer
	stderr      *bytes.Buffer
	configPath  string
	profilePath string
	sealPath    string
	plainConfig []byte
	networkId   sidecar.Id
}

// Installs the plain and gateway settings in test-owned paths.
func newTestGatewayUninstall(t *testing.T) *testGatewayUninstallFixture {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the harness fixtures use POSIX paths")
	}
	home, state := t.TempDir(), t.TempDir()
	configPath := filepath.Join(home, ".codex", "config.toml")
	if err := os.Mkdir(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte("model = \"original-model\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	urPath := filepath.Join(home, "ur")
	executable, homeDirectory := urHarnessExecutable, urHarnessHome
	t.Cleanup(func() { urHarnessExecutable, urHarnessHome = executable, homeDirectory })
	urHarnessExecutable = func() (string, error) { return urPath, nil }
	urHarnessHome = func() (string, error) { return home, nil }
	cli, stdout, stderr := newTestUrCli("")
	cli.stateDirectory = func(instance string) (string, error) {
		if instance != "test" {
			t.Errorf("opening installation instance %q, want test", instance)
		}
		return state, nil
	}
	cli.spawnDaemon = func([]string) error {
		t.Error("uninstall tried to start a daemon")
		return errors.New("unexpected daemon spawn")
	}
	args := &mcp.HarnessInstallArgs{
		Harness:        "codex",
		Instance:       "test",
		Home:           home,
		UrPath:         urPath,
		StateDirectory: state,
		Ingest:         cli.ingest,
	}
	install := func() {
		plan, err := mcp.PlanHarnessInstall(args)
		if err != nil {
			t.Fatal(err)
		}
		if err := plan.Write(); err != nil {
			t.Fatal(err)
		}
	}
	install()
	plain := readTestGatewayUninstallFile(t, configPath)
	networkId := sidecar.NewId()
	model := "test-model-high"
	args.Gateway = &mcp.HarnessGateway{
		Port: 30123, NetworkId: networkId, Agent: "release-bot", Default: true,
		Tiers: map[string]string{sidecar.HarnessModelsTierModel: model},
		Models: []*mcp.HarnessGatewayModel{
			{Name: model, ContextWindow: 131072, MaxOutput: 32768, Tools: true, Effort: "high"},
		},
		StreamIdleTimeoutMillis: 300000,
	}
	install()
	if bytes.Equal(readTestGatewayUninstallFile(t, configPath), plain) {
		t.Fatal("the gateway fixture did not replace the default settings")
	}
	return &testGatewayUninstallFixture{
		cli:         cli,
		stdout:      stdout,
		stderr:      stderr,
		configPath:  configPath,
		profilePath: filepath.Join(home, ".codex", "ur.config.toml"),
		sealPath:    filepath.Join(state, "harness", "codex.json"),
		plainConfig: plain,
		networkId:   networkId,
	}
}

// Reads a file written by the install plan.
func readTestGatewayUninstallFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
