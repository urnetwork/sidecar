// Uninstall tests through the CLI parser, the sealed removal plan and local daemon control.

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// Checks both forms' usage and rejects --project with --gateway, and the plain form while it is unbuilt, before
// loading the installation.
func TestUninstallGatewayUsage(t *testing.T) {
	for _, test := range []struct {
		name     string
		args     []string
		wantExit int
	}{
		{name: "help", args: []string{"--help"}, wantExit: urExitOk},
		{name: "bare", wantExit: urExitUsage},
		{name: "plain", args: []string{"codex"}, wantExit: urExitFailed},
		{name: "plain project", args: []string{"codex", "--project"}, wantExit: urExitFailed},
		{name: "project", args: []string{"codex", "--gateway", "--project"}, wantExit: urExitUsage},
		{name: "project first", args: []string{"codex", "--project", "--gateway"}, wantExit: urExitUsage},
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

// Restores a real installation through ur uninstall <harness> --gateway when the instance has no daemon.
func TestUninstallGatewayRestoresWithoutStartingDaemon(t *testing.T) {
	for _, args := range [][]string{
		{"uninstall", "codex", "--gateway"},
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
			!strings.Contains(output, "ur --instance=test gateway grants --network="+fixture.networkId.String()) ||
			!strings.Contains(output, "ur --instance=test gateway grants revoke <grant>") {
			t.Errorf("%s dialed %d times and printed %q", args[0], dials, fixture.stdout)
		}
		fixture.checkRestored(t)
	}
}

// Refuses a readable seal copied from a different installation before preview, consent or daemon access.
func TestUninstallGatewayRejectsForeignSeal(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(seal *mcp.HarnessSeal)
	}{
		{name: "harness", change: func(seal *mcp.HarnessSeal) { seal.Harness = "claude-code" }},
		{name: "home", change: func(seal *mcp.HarnessSeal) { seal.Home = filepath.Join(seal.Home, "other-home") }},
		{name: "instance", change: func(seal *mcp.HarnessSeal) { seal.Instance = "other-instance" }},
		{name: "project", change: func(seal *mcp.HarnessSeal) { seal.ProjectDirectory = seal.Home }},
	} {
		fixture := newTestGatewayUninstall(t)
		config := readTestGatewayUninstallFile(t, fixture.configPath)
		profile := readTestGatewayUninstallFile(t, fixture.profilePath)
		seal := &mcp.HarnessSeal{}
		if err := json.Unmarshal(readTestGatewayUninstallFile(t, fixture.sealPath), seal); err != nil {
			t.Fatal(err)
		}
		test.change(seal)
		foreignSeal, err := json.Marshal(seal)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fixture.sealPath, foreignSeal, 0o600); err != nil {
			t.Fatal(err)
		}
		fixture.cli.openTty = func() (urTty, error) {
			t.Errorf("%s mismatch reached confirmation", test.name)
			return nil, errors.New("unexpected confirmation")
		}
		fixture.cli.socketPath = func(string) (string, error) {
			t.Errorf("%s mismatch looked for a daemon", test.name)
			return "", errors.New("unexpected daemon lookup")
		}
		args := []string{"ur", "--instance=test", "uninstall", "codex", "--gateway"}
		if code := fixture.cli.main(t.Context(), args); code != urExitFailed ||
			!strings.Contains(fixture.stderr.String(), "the gateway seal is for another install") {
			t.Errorf("%s mismatch returned exit %d and %q", test.name, code, fixture.stderr)
		}
		if fixture.stdout.Len() != 0 {
			t.Errorf("%s mismatch disclosed a removal preview: %s", test.name, fixture.stdout)
		}
		if !bytes.Equal(readTestGatewayUninstallFile(t, fixture.configPath), config) ||
			!bytes.Equal(readTestGatewayUninstallFile(t, fixture.profilePath), profile) ||
			!bytes.Equal(readTestGatewayUninstallFile(t, fixture.sealPath), foreignSeal) {
			t.Errorf("%s mismatch changed installation files", test.name)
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
	fixture.serveGrants(t, grants)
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

// Reports an unread grant list even when the RPC succeeds and returns a plausible matching row.
func TestUninstallGatewayReportsUnreadGrants(t *testing.T) {
	fixture := newTestGatewayUninstall(t)
	fixture.cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	unread := "network " + fixture.networkId.String() + ": test grant store unavailable"
	grants := &testUrGrantsMethod{reply: &sidecar.GatewayGrantsReply{
		Grants: []*sidecar.GatewayGrantView{{
			NetworkId: fixture.networkId,
			Grant: &sidecar.GatewayGrant{
				GrantId: sidecar.NewId(), Harness: "codex", AgentLabel: "release-bot",
			},
		}},
		Unread: []string{unread},
	}}
	fixture.serveGrants(t, grants)
	args := []string{"ur", "--instance=test", "uninstall", "codex", "--gateway"}
	if code := fixture.cli.main(t.Context(), args); code != urExitOk {
		t.Fatalf("exit %d: %s", code, fixture.stderr)
	}
	fixture.checkRestored(t)
	output := fixture.stdout.String()
	for _, expected := range []string{
		"gateway grant cleanup is unresolved for codex, agent release-bot, network " + fixture.networkId.String(),
		"none was revoked",
		unread,
		"ur --instance=test gateway grants --network=" + fixture.networkId.String(),
		"ur --instance=test gateway grants revoke <grant>",
	} {
		if !strings.Contains(output, expected) {
			t.Errorf("missing %q in grant cleanup output: %s", expected, output)
		}
	}
	grants.stateLock.Lock()
	defer grants.stateLock.Unlock()
	if len(grants.asked) != 1 || grants.asked[0].Action != sidecar.GatewayGrantsActionList ||
		grants.asked[0].Network != fixture.networkId.String() {
		t.Errorf("expected only the selected network's list: %+v", grants.asked)
	}
}

// Cancels the real gateway cleanup handshake after its hello reaches the selected instance's socket.
func TestUninstallGatewayCanceledHello(t *testing.T) {
	fixture := newTestGatewayUninstall(t)
	fixture.cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	args := []string{"ur", "--instance=test", "uninstall", "codex", "--gateway"}
	if code := runTestUrCanceledHello(t, fixture.cli, args); code != urExitOk {
		t.Fatalf("exit %d: %s", code, fixture.stderr)
	}
	fixture.checkRestored(t)
	output := fixture.stdout.String()
	if !strings.Contains(output, context.Canceled.Error()) ||
		!strings.Contains(output, "ur --instance=test gateway grants --network="+fixture.networkId.String()) {
		t.Errorf("missing actionable cleanup report: %s", output)
	}
}

// Leaves the spawn fallback idle when the normal daemon command's first dial ends in cancellation.
func TestDaemonConnectCanceledHelloDoesNotSpawn(t *testing.T) {
	cli, _, stderr := newTestUrCli("")
	cli.spawnDaemon = func([]string) error {
		t.Error("a canceled command tried to start a daemon")
		return errors.New("unexpected daemon spawn")
	}
	args := []string{"ur", "--instance=test", "gateway", "grants"}
	if code := runTestUrCanceledHello(t, cli, args); code != urExitFailed ||
		!strings.Contains(stderr.String(), context.Canceled.Error()) {
		t.Errorf("canceled daemon command returned exit %d and %q", code, stderr)
	}
}

// Cancels only after the inert Unix peer receives a real control hello, then checks the peer gets EOF.
func runTestUrCanceledHello(t *testing.T, cli *urCli, args []string) int {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("this fixture uses a Unix socket")
	}
	socketPath := filepath.Join(shortTestDirectory(t), "s")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	if err := listener.SetDeadline(time.Now().Add(urTestTimeout)); err != nil {
		listener.Close()
		t.Fatal(err)
	}
	cli.socketPath = func(instance string) (string, error) {
		if instance != "test" {
			t.Errorf("looking for daemon instance %q, want test", instance)
		}
		return socketPath, nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	var code int
	go func() {
		defer close(done)
		code = cli.main(ctx, args)
	}()
	var conn *net.UnixConn
	t.Cleanup(func() {
		cancel()
		listener.Close()
		if conn != nil {
			conn.Close()
		}
		select {
		case <-done:
		case <-time.After(urTestTimeout):
			t.Error("the CLI did not exit after its test socket closed")
		}
	})
	conn, err = listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(urTestTimeout)); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	line, err := reader.ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	hello := &sidecar.DaemonHello{}
	if err := json.Unmarshal(line, hello); err != nil || hello.Mode != sidecar.DaemonModeControl {
		t.Fatalf("expected the control hello, got %q (%v)", line, err)
	}
	cancel()
	if value, err := reader.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF without an RPC after cancellation, got %d (%v)", value, err)
	}
	select {
	case <-done:
		return code
	case <-time.After(urTestTimeout):
		t.Fatal("the CLI did not exit after canceling hello")
		return urExitFailed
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

// Points the CLI at a private daemon speaking the normal control protocol.
func (self *testGatewayUninstallFixture) serveGrants(t *testing.T, grants *testUrGrantsMethod) {
	t.Helper()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.RegisterMethod(grants.method()); err != nil {
			t.Fatal(err)
		}
	})
	self.cli.socketPath = func(instance string) (string, error) {
		if instance != "test" {
			t.Errorf("looking for daemon instance %q, want test", instance)
		}
		return daemon.socketPath, nil
	}
}

// Checks the effects of a confirmed local removal regardless of the daemon outcome.
func (self *testGatewayUninstallFixture) checkRestored(t *testing.T) {
	t.Helper()
	if got := readTestGatewayUninstallFile(t, self.configPath); !bytes.Equal(got, self.plainConfig) {
		t.Errorf("did not restore config byte for byte: %s", got)
	}
	if _, err := os.Stat(self.profilePath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("did not remove the gateway profile: %v", err)
	}
	var seal mcp.HarnessSeal
	if err := json.Unmarshal(readTestGatewayUninstallFile(t, self.sealPath), &seal); err != nil ||
		seal.Gateway != nil || seal.Harness != "codex" {
		t.Errorf("remaining seal gateway=%v, harness=%q, err=%v", seal.Gateway, seal.Harness, err)
	}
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
