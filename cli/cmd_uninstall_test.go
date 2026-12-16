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

// Checks both forms' usage, and refuses --project with --gateway, and the plain form's --project while no project
// uninstall is built, before loading the installation.
func TestUninstallGatewayUsage(t *testing.T) {
	for _, test := range []struct {
		name     string
		args     []string
		wantExit int
		want     string
	}{
		{name: "help", args: []string{"--help"}, wantExit: urExitOk, want: "ur uninstall <harness> --gateway"},
		{name: "bare", wantExit: urExitUsage, want: "ur uninstall <harness> --gateway"},
		{name: "plain project", args: []string{"codex", "--project"}, wantExit: urExitFailed,
			want: "ur uninstall codex --project is not built yet"},
		{name: "project", args: []string{"codex", "--gateway", "--project"}, wantExit: urExitUsage,
			want: "ur uninstall <harness> --gateway"},
		{name: "project first", args: []string{"codex", "--project", "--gateway"}, wantExit: urExitUsage,
			want: "ur uninstall <harness> --gateway"},
	} {
		cli, stdout, stderr := newTestUrCli("")
		cli.stateDirectory = func(string) (string, error) {
			t.Errorf("%s opened the installation", test.name)
			return "", errors.New("unexpected state read")
		}
		if code := cli.main(t.Context(), append([]string{"ur", "uninstall"}, test.args...)); code != test.wantExit {
			t.Errorf("%s: exit %d, want %d: %s", test.name, code, test.wantExit, stderr)
		}
		if !strings.Contains(stdout.String()+stderr.String(), test.want) {
			t.Errorf("%s: %q missing: %s%s", test.name, test.want, stdout, stderr)
		}
	}
}

// Refuses a harness whose whole uninstall this release lacks, and an unknown one, by name, writing nothing and
// asking nothing.
func TestUninstallRefusesOtherHarnesses(t *testing.T) {
	for _, test := range []struct {
		harness string
		want    string
	}{
		{harness: "claude", want: "whole uninstall of claude is unavailable"},
		{harness: "no-such-harness", want: mcp.ErrHarnessUnknown.Error()},
	} {
		fixture := newTestCodexRemoval(t)
		fixture.onPrompt = func() { t.Errorf("%s reached a prompt", test.harness) }
		fixture.cli.socketPath = func(string) (string, error) {
			t.Errorf("%s looked for a daemon", test.harness)
			return "", os.ErrNotExist
		}
		fixture.cli.stateDirectory = func(string) (string, error) { return fixture.state, nil }
		fixture.cli.openTty = func() (urTty, error) {
			t.Errorf("%s opened the terminal", test.harness)
			return nil, errors.New("unexpected terminal")
		}
		stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
		fixture.cli.stdout, fixture.cli.stderr = stdout, stderr
		if code := fixture.cli.main(t.Context(), []string{"ur", "--instance=test", "uninstall", test.harness}); code != urExitFailed ||
			stdout.Len() != 0 || !strings.Contains(stderr.String(), test.want) {
			t.Errorf("%s returned %d with %s%s", test.harness, code, stdout, stderr)
		}
		if entries, err := os.ReadDir(fixture.state); err != nil || len(entries) != 0 {
			t.Errorf("%s wrote into the state directory: %v %v", test.harness, entries, err)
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

// The real command parser and install writer use only a private home, state directory and terminal here.
type testCodexRemoval struct {
	cli *urCli
	// the harness run names, codex unless a test installs a peer
	harness  string
	state    string
	config   string
	hooks    string
	skill    string
	seal     string
	record   string
	proof    string
	onPrompt func()
}

// Keep the settings lookup local. An ordinary removal needs no daemon, even to look up its socket.
func newTestCodexRemoval(t *testing.T) *testCodexRemoval {
	t.Helper()
	cli, _, _ := newTestUrCli("")
	home := t.TempDir()
	fixture := &testCodexRemoval{
		cli:     cli,
		harness: "codex",
		config:  filepath.Join(home, ".codex", "config.toml"),
		hooks:   filepath.Join(home, ".codex", "hooks.json"),
		skill:   filepath.Join(home, ".agents", "skills", sidecar.SkillName, "SKILL.md"),
	}
	fixture.useState(t.TempDir())
	executable, homeDirectory := urHarnessExecutable, urHarnessHome
	t.Cleanup(func() { urHarnessExecutable, urHarnessHome = executable, homeDirectory })
	urHarnessExecutable = func() (string, error) { return filepath.Join(home, "ur"), nil }
	urHarnessHome = func() (string, error) { return home, nil }
	cli.stdin = strings.NewReader("yes\n")
	cli.dialDaemon = func(context.Context, string, *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
		t.Fatal("unexpected daemon dial")
		return nil, os.ErrNotExist
	}
	cli.spawnDaemon = func([]string) error {
		t.Fatal("unexpected daemon start")
		return os.ErrNotExist
	}
	return fixture
}

// A fresh instance directory can encounter previously installed bytes in the same home.
func (self *testCodexRemoval) useState(directory string) {
	self.state = directory
	self.seal = filepath.Join(directory, "harness", "codex.json")
	self.record = filepath.Join(directory, "harness", "codex.install")
	self.proof = self.record + ".proof"
}

// An empty answer means there is no terminal. An optional change at the prompt separates preview from write. extra
// follows the harness name.
func (self *testCodexRemoval) run(t *testing.T, instance string, command string, answer string, want int, extra ...string) (string, string) {
	t.Helper()
	tty := &testTty{lines: []string{answer}}
	stderr := &bytes.Buffer{}
	self.cli.stdout, self.cli.stderr = tty, stderr
	self.cli.openTty = func() (urTty, error) {
		if answer == "" {
			return nil, errors.New("no test terminal")
		}
		if self.onPrompt != nil {
			self.onPrompt()
		}
		return tty, nil
	}
	self.cli.socketPath = func(string) (string, error) {
		if command != "install" {
			t.Fatal("ordinary uninstall looked for a daemon")
		}
		return "", os.ErrNotExist
	}
	self.cli.stateDirectory = func(selected string) (string, error) {
		if selected != instance {
			t.Fatalf("opened instance %q, want %q", selected, instance)
		}
		return self.state, nil
	}
	args := append([]string{"ur", "--instance=" + instance, command, self.harness}, extra...)
	if code := self.cli.main(t.Context(), args); code != want {
		t.Fatalf("%v returned %d, want %d: %s%s", args, code, want, tty.written.String(), stderr)
	}
	return tty.written.String(), stderr.String()
}

// Capture both the visible files and the local records, so refusal cannot silently rewrite either.
func (self *testCodexRemoval) snapshot(t *testing.T) map[string][]byte {
	t.Helper()
	files := map[string][]byte{}
	for _, path := range []string{self.config, self.hooks, self.skill, self.seal, self.record, self.proof} {
		files[path] = readTestGatewayUninstallFile(t, path)
	}
	return files
}

// Check exact contents including whitespace and the last newline.
func checkTestCodexFiles(t *testing.T, files map[string][]byte) {
	t.Helper()
	for path, content := range files {
		if !bytes.Equal(readTestGatewayUninstallFile(t, path), content) {
			t.Fatalf("unexpected change to %s", path)
		}
	}
}

// A dangling link also counts as a remaining file.
func checkTestCodexAbsent(t *testing.T, paths ...string) {
	t.Helper()
	for _, path := range paths {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %s to be absent, got %v", path, err)
		}
	}
}

// Install, repeat, preview and remove through the ordinary commands for both instance spellings.
func TestUninstallCodexUserRoundTrip(t *testing.T) {
	for _, instance := range []string{"default", "test"} {
		fixture := newTestCodexRemoval(t)
		output, _ := fixture.run(t, instance, "install", "yes", urExitOk)
		if !strings.Contains(output, "config.toml") || strings.Count(output, "[y/N]") != 1 {
			t.Fatal("missing install preview or consent")
		}
		files := fixture.snapshot(t)
		output, _ = fixture.run(t, instance, "install", "", urExitOk)
		if !strings.Contains(output, "nothing to change") {
			t.Fatal("the second install was not idempotent")
		}
		checkTestCodexFiles(t, files)
		output, _ = fixture.run(t, instance, "uninstall", "yes", urExitOk)
		prompt := strings.Index(output, "[y/N]")
		if prompt < 0 || strings.Count(output, "[y/N]") != 1 {
			t.Fatal("expected one uninstall confirmation")
		}
		for _, path := range []string{fixture.config, fixture.hooks, fixture.skill} {
			if !strings.Contains(output[:prompt], filepath.ToSlash(path)) {
				t.Fatalf("missing preview for %s", path)
			}
		}
		checkTestCodexAbsent(t, fixture.config, fixture.hooks, fixture.skill, fixture.seal, fixture.record, fixture.proof)
		output, _ = fixture.run(t, instance, "uninstall", "", urExitOk)
		if !strings.Contains(output, "nothing to uninstall") {
			t.Fatal("missing empty-install result")
		}
	}
}

// An identical preexisting entry, unlike a new one, belongs to the person even after another install.
func TestUninstallCodexKeepsIdenticalEntries(t *testing.T) {
	fixture := newTestCodexRemoval(t)
	fixture.run(t, "test", "install", "yes", urExitOk)
	files := fixture.snapshot(t)
	fixture.useState(t.TempDir())
	original := []byte("{\n  \"other\": \"user value\"\n}\n")
	if err := os.WriteFile(fixture.hooks, original, 0o600); err != nil {
		t.Fatal(err)
	}
	fixture.run(t, "test", "install", "yes", urExitOk)
	fixture.run(t, "test", "install", "", urExitOk)
	output, _ := fixture.run(t, "test", "uninstall", "yes", urExitOk)
	if strings.Contains(output, "config.toml") || strings.Contains(output, "SKILL.md") || !strings.Contains(output, "hooks.json") {
		t.Fatal("the preview must contain only the hook edits")
	}
	checkTestCodexFiles(t, map[string][]byte{
		fixture.config: files[fixture.config],
		fixture.hooks:  original,
		fixture.skill:  files[fixture.skill],
	})
	checkTestCodexAbsent(t, fixture.seal, fixture.record, fixture.proof)
}

// A changed plain skill is named and kept. Nothing changes on refusal or when only stdin is available.
func TestUninstallCodexRequiresConsent(t *testing.T) {
	fixture := newTestCodexRemoval(t)
	fixture.run(t, "test", "install", "yes", urExitOk)
	if err := os.WriteFile(fixture.skill, []byte("# Personal notes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	files := fixture.snapshot(t)
	output, _ := fixture.run(t, "test", "uninstall", "no", urExitOk)
	if !strings.Contains(output, "nothing changed") || strings.Count(output, "[y/N]") != 1 {
		t.Fatal("refusal did not stop the uninstall")
	}
	checkTestCodexFiles(t, files)
	_, diagnostic := fixture.run(t, "test", "uninstall", "", urExitFailed)
	if !strings.Contains(diagnostic, errUrNoTty.Error()) {
		t.Fatal("stdin substituted for a terminal")
	}
	checkTestCodexFiles(t, files)
	output, _ = fixture.run(t, "test", "uninstall", "yes", urExitOk)
	named, prompt := strings.Index(output, fixture.skill), strings.Index(output, "[y/N]")
	if named < 0 || prompt < named || strings.Contains(output, "Personal notes") {
		t.Fatal("expected the changed skill's name alone before consent")
	}
	checkTestCodexFiles(t, map[string][]byte{fixture.skill: files[fixture.skill]})
	checkTestCodexAbsent(t, fixture.config, fixture.hooks, fixture.record, fixture.seal, fixture.proof)
}

// Even an ordinary reinstall cannot turn a pre-ownership config seal into proof of first write.
func TestUninstallCodexRefusesLegacySeal(t *testing.T) {
	fixture := newTestCodexRemoval(t)
	fixture.run(t, "test", "install", "yes", urExitOk)
	files := fixture.snapshot(t)
	for _, path := range []string{fixture.record, fixture.proof} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		delete(files, path)
	}
	fixture.run(t, "test", "install", "", urExitOk)
	output, diagnostic := fixture.run(t, "test", "uninstall", "yes", urExitFailed)
	if output != "" || !strings.Contains(diagnostic, "no first-write ownership record") {
		t.Fatalf("expected refusal before preview, got %s%s", output, diagnostic)
	}
	checkTestCodexFiles(t, files)
	checkTestCodexAbsent(t, fixture.record, fixture.proof)
}

// Copy a genuine foreign seal together with its matching ownership and proof, once before preview and once at the prompt.
// The second case requires the writer to re-open the selected instance's records.
func TestUninstallCodexRejectsCopiedInstance(t *testing.T) {
	fixture := newTestCodexRemoval(t)
	fixture.run(t, "other", "install", "yes", urExitOk)
	foreign := fixture.snapshot(t)
	fixture.run(t, "other", "uninstall", "yes", urExitOk)
	fixture.run(t, "test", "install", "yes", urExitOk)
	local := fixture.snapshot(t)
	copyRecords := func(files map[string][]byte) {
		for _, path := range []string{fixture.seal, fixture.record, fixture.proof} {
			if err := os.WriteFile(path, files[path], 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	expected := map[string][]byte{
		fixture.seal:   foreign[fixture.seal],
		fixture.record: foreign[fixture.record],
		fixture.proof:  foreign[fixture.proof],
		fixture.config: local[fixture.config],
		fixture.hooks:  local[fixture.hooks],
		fixture.skill:  local[fixture.skill],
	}
	copyRecords(foreign)
	output, diagnostic := fixture.run(t, "test", "uninstall", "yes", urExitFailed)
	if output != "" || !strings.Contains(diagnostic, "another instance") {
		t.Fatal("copied metadata should fail before preview")
	}
	checkTestCodexFiles(t, expected)
	_, diagnostic = fixture.run(t, "test", "install", "yes", urExitFailed)
	if !strings.Contains(diagnostic, "another instance") {
		t.Fatal("reinstall accepted another instance's ownership")
	}
	checkTestCodexFiles(t, expected)
	copyRecords(local)
	fixture.onPrompt = func() { copyRecords(foreign) }
	output, diagnostic = fixture.run(t, "test", "uninstall", "yes", urExitFailed)
	if !strings.Contains(output, "[y/N]") || !strings.Contains(diagnostic, "another instance") {
		t.Fatal("write did not recheck the selected instance")
	}
	checkTestCodexFiles(t, expected)
}

// An unavailable ownership record must stop the first write. Fixing the path permits an ordinary retry.
func TestUninstallCodexNeedsOwnershipBeforeInstall(t *testing.T) {
	fixture := newTestCodexRemoval(t)
	if err := os.MkdirAll(fixture.record, 0o700); err != nil {
		t.Fatal(err)
	}
	fixture.run(t, "test", "install", "yes", urExitFailed)
	checkTestCodexAbsent(t, fixture.seal, fixture.config, fixture.hooks, fixture.skill)
	if err := os.Remove(fixture.record); err != nil {
		t.Fatal(err)
	}
	fixture.run(t, "test", "install", "yes", urExitOk)
	fixture.run(t, "test", "uninstall", "yes", urExitOk)
	checkTestCodexAbsent(t, fixture.seal, fixture.record, fixture.proof, fixture.config, fixture.hooks, fixture.skill)
}

// On a private Unix filesystem, prevent the last deletion after the configuration edits have been applied.
// The ordinary retry must use the recorded remainder and leave an intervening user file alone.
func TestUninstallCodexResumesPartialWrite(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("requires Unix directory permissions enforced for a non-root owner")
	}
	fixture := newTestCodexRemoval(t)
	fixture.run(t, "test", "install", "yes", urExitOk)
	dir := filepath.Dir(fixture.skill)
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	_, diagnostic := fixture.run(t, "test", "uninstall", "yes", urExitFailed)
	if !strings.Contains(diagnostic, "ur --instance=test uninstall codex again") {
		t.Fatal("failed uninstall omitted recovery instructions")
	}
	checkTestCodexAbsent(t, fixture.config, fixture.hooks)
	readTestGatewayUninstallFile(t, fixture.skill)
	readTestGatewayUninstallFile(t, fixture.seal)
	if !bytes.Contains(readTestGatewayUninstallFile(t, fixture.record), []byte(`"uninstalling"`)) {
		t.Fatal("incomplete removal lost its journal")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	other := []byte("model = 'personal'\n")
	if err := os.WriteFile(fixture.config, other, 0o600); err != nil {
		t.Fatal(err)
	}
	output, _ := fixture.run(t, "test", "uninstall", "yes", urExitFailed)
	if output != "" {
		t.Fatal("a third file state reached confirmation")
	}
	checkTestCodexFiles(t, map[string][]byte{fixture.config: other})
	readTestGatewayUninstallFile(t, fixture.skill)
	if err := os.Remove(fixture.config); err != nil {
		t.Fatal(err)
	}
	output, _ = fixture.run(t, "test", "uninstall", "yes", urExitOk)
	if !strings.Contains(output, "SKILL.md") || strings.Contains(output, "config.toml") || strings.Contains(output, "hooks.json") {
		t.Fatal("the recovered preview included edits that already succeeded")
	}
	checkTestCodexAbsent(t, fixture.config, fixture.hooks, fixture.skill, fixture.seal, fixture.record, fixture.proof)
}

// The ordinary form refuses an installed gateway, naming the gateway form. Only the explicit gateway form restores
// its settings, and the ordinary form then removes the rest, as its refusal said.
func TestUninstallCodexKeepsGatewaySeparate(t *testing.T) {
	fixture := newTestGatewayUninstall(t)
	config := readTestGatewayUninstallFile(t, fixture.configPath)
	profile := readTestGatewayUninstallFile(t, fixture.profilePath)
	seal := readTestGatewayUninstallFile(t, fixture.sealPath)
	fixture.cli.openTty = func() (urTty, error) {
		t.Fatal("ordinary command tried to remove the gateway")
		return nil, os.ErrNotExist
	}
	fixture.cli.socketPath = func(string) (string, error) {
		t.Fatal("ordinary command looked for the gateway daemon")
		return "", os.ErrNotExist
	}
	args := []string{"ur", "--instance=test", "uninstall", "codex"}
	if code := fixture.cli.main(t.Context(), args); code != urExitFailed || fixture.stdout.Len() != 0 ||
		!strings.Contains(fixture.stderr.String(), "gateway install is unavailable") ||
		!strings.Contains(fixture.stderr.String(), "ur --instance=test uninstall codex --gateway, then run this again") {
		t.Fatalf("plain form returned %d with %s%s", code, fixture.stdout, fixture.stderr)
	}
	checkTestCodexFiles(t, map[string][]byte{
		fixture.configPath:  config,
		fixture.profilePath: profile,
		fixture.sealPath:    seal,
	})
	fixture.cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	fixture.cli.socketPath = func(string) (string, error) { return "", os.ErrNotExist }
	fixture.cli.dialDaemon = func(context.Context, string, *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
		t.Fatal("attempted a real gateway connection")
		return nil, os.ErrNotExist
	}
	if code := fixture.cli.main(t.Context(), append(args, "--gateway")); code != urExitOk ||
		!strings.Contains(fixture.stdout.String(), "none was revoked") {
		t.Fatalf("explicit gateway form returned %d with %s%s", code, fixture.stdout, fixture.stderr)
	}
	fixture.checkRestored(t)
	fixture.stdout.Reset()
	fixture.cli.socketPath = func(string) (string, error) {
		t.Fatal("ordinary command looked for a daemon")
		return "", os.ErrNotExist
	}
	if code := fixture.cli.main(t.Context(), args); code != urExitOk ||
		!strings.Contains(fixture.stdout.String(), "removed ur's Codex user install for this instance") {
		t.Fatalf("plain form after the gateway form returned %d with %s%s", code, fixture.stdout, fixture.stderr)
	}
	checkTestCodexAbsent(t, fixture.profilePath, fixture.sealPath)
}

// Ownership is a separate local record. Matching the real seal cannot legitimize a changed first-write
// decision, a fabricated completion or a different transition set, even before the first preview.
func TestUninstallCodexRefusesChangedOwnership(t *testing.T) {
	for _, field := range []string{"created", "created_dir", "edits", "complete", "proof"} {
		fixture := newTestCodexRemoval(t)
		fixture.run(t, "test", "install", "yes", urExitOk)
		// Start a new installation alongside existing, byte-identical config and skill files.
		fixture.useState(t.TempDir())
		if err := os.Remove(fixture.hooks); err != nil {
			t.Fatal(err)
		}
		fixture.run(t, "test", "install", "yes", urExitOk)
		files := fixture.snapshot(t)
		path := fixture.record
		record := files[path]
		var changed []byte
		switch field {
		case "created", "created_dir":
			key := `"` + field + `":`
			changed = bytes.ReplaceAll(record, []byte(key+"false"), []byte(key+"true"))
		case "edits":
			changed = bytes.Replace(record, []byte(`"start":0`), []byte(`"start":1`), 1)
		case "complete":
			home := filepath.Dir(filepath.Dir(fixture.config))
			pending, err := json.Marshal(map[string]any{
				"instance": "test", "home": home, "ur_path": filepath.Join(home, "ur"),
				"files": map[string]any{}, "complete": true,
			})
			if err != nil {
				t.Fatal(err)
			}
			changed = append(bytes.Clone(record[:len(record)-2]), []byte(`,"uninstalling":`)...)
			changed = append(changed, pending...)
			changed = append(changed, '}', '\n')
		case "proof":
			path = fixture.proof
			changed = bytes.Clone(files[path])
			changed[0] ^= 1
		}
		if bytes.Equal(changed, files[path]) || path == fixture.record && !json.Valid(changed) {
			t.Fatalf("invalid alteration fixture for %s", field)
		}
		if err := os.WriteFile(path, changed, 0o600); err != nil {
			t.Fatal(err)
		}
		files[path] = changed
		fixture.onPrompt = func() { t.Fatalf("%s reached a prompt", field) }
		output, diagnostic := fixture.run(t, "test", "uninstall", "yes", urExitFailed)
		if output != "" || !strings.Contains(diagnostic, "ownership") {
			t.Fatalf("%s reached a preview or lacked a diagnosis: %s%s", field, output, diagnostic)
		}
		checkTestCodexFiles(t, files)
		fixture.run(t, "test", "install", "yes", urExitFailed)
		checkTestCodexFiles(t, files)
	}
}

// Another install of the instance that names the same skill keeps it: an older seal naming it explicitly, whatever
// the current adapter registry holds, and a real Grok Build install, which reads the same ~/.agents/skills.
func TestUninstallCodexKeepsSharedSkill(t *testing.T) {
	for _, peer := range []string{"historical", "grok"} {
		fixture := newTestCodexRemoval(t)
		fixture.run(t, "test", "install", "yes", urExitOk)
		files := fixture.snapshot(t)
		kept := map[string][]byte{fixture.skill: files[fixture.skill]}
		if peer == "grok" {
			fixture.harness = "grok"
			fixture.run(t, "test", "install", "yes", urExitOk)
			fixture.harness = "codex"
			other := filepath.Join(fixture.state, "harness", "grok.json")
			kept[other] = readTestGatewayUninstallFile(t, other)
		} else {
			other := filepath.Join(fixture.state, "harness", "historical-agents.json")
			seal := mcp.HarnessSeal{
				Version: 1, Harness: "historical-agents", Instance: "test", Home: filepath.Dir(filepath.Dir(fixture.config)),
				Files: []*mcp.HarnessSealFile{{Path: fixture.skill}},
			}
			content, err := json.Marshal(seal)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(other, content, 0o600); err != nil {
				t.Fatal(err)
			}
			kept[other] = content
		}
		if !bytes.Equal(readTestGatewayUninstallFile(t, fixture.skill), files[fixture.skill]) {
			t.Fatalf("%s: the peer's install changed the shared skill", peer)
		}
		output, _ := fixture.run(t, "test", "uninstall", "yes", urExitOk)
		named, prompt := strings.Index(output, "keeping shared skill"), strings.Index(output, "[y/N]")
		if named < 0 || prompt <= named || !strings.Contains(output[named:prompt], fixture.skill) || strings.Count(output, fixture.skill) != 1 {
			t.Fatalf("%s: shared path must be named and omitted from the diff: %s", peer, output)
		}
		checkTestCodexFiles(t, kept)
		checkTestCodexAbsent(t, fixture.config, fixture.hooks, fixture.record, fixture.seal, fixture.proof)
	}
}

// A project install in another directory holds the person's committed files: the user uninstall leaves them and the
// project's seal as they are, and the project form, unbuilt, refuses before it reads either install.
func TestUninstallCodexLeavesProjectInstall(t *testing.T) {
	fixture := newTestCodexRemoval(t)
	fixture.run(t, "test", "install", "yes", urExitOk)
	project := t.TempDir()
	fixture.cli.cwd = func() (string, error) { return project, nil }
	fixture.run(t, "test", "install", "yes", urExitOk, "--project")
	projectFiles := map[string][]byte{}
	if err := filepath.WalkDir(project, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		projectFiles[path] = readTestGatewayUninstallFile(t, path)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	projectSeals, err := filepath.Glob(filepath.Join(fixture.state, "harness", "codex.project.*.json"))
	if err != nil || len(projectSeals) != 1 || len(projectFiles) == 0 {
		t.Fatalf("the project install wrote %d files and %d seals (%v)", len(projectFiles), len(projectSeals), err)
	}
	projectFiles[projectSeals[0]] = readTestGatewayUninstallFile(t, projectSeals[0])
	userFiles := fixture.snapshot(t)
	stateDirectory := fixture.cli.stateDirectory
	fixture.cli.stateDirectory = func(string) (string, error) {
		t.Error("the project form opened the installation")
		return "", errors.New("unexpected state read")
	}
	stderr := &bytes.Buffer{}
	fixture.cli.stderr = stderr
	if code := fixture.cli.main(t.Context(), []string{"ur", "--instance=test", "uninstall", "codex", "--project"}); code != urExitFailed ||
		!strings.Contains(stderr.String(), "ur uninstall codex --project is not built yet") {
		t.Fatalf("the project form returned %d with %s", code, stderr)
	}
	checkTestCodexFiles(t, projectFiles)
	checkTestCodexFiles(t, userFiles)
	fixture.cli.stateDirectory = stateDirectory
	output, _ := fixture.run(t, "test", "uninstall", "yes", urExitOk)
	if strings.Contains(output, project) {
		t.Fatalf("the user uninstall previewed the project's files: %s", output)
	}
	checkTestCodexFiles(t, projectFiles)
	checkTestCodexAbsent(t, fixture.config, fixture.hooks, fixture.skill, fixture.seal, fixture.record, fixture.proof)
}
