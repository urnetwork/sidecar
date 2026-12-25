//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

func newSkillInstructionsTestServer(t *testing.T, settings *sidecar.SidecarSettings) (*McpServer, *HarnessInstallArgs) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fixture uses a local Unix socket")
	}
	home := t.TempDir()
	state := shortMcpTestDirectory(t)
	executable := filepath.Join(state, "ur")
	if err := os.WriteFile(executable, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	daemon, err := sidecar.NewDaemon(t.Context(), &sidecar.DaemonSettings{
		Instance:       settings.Instance,
		StateDirectory: state,
		SocketPath:     filepath.Join(state, "s"),
		Local:          settings.LocalSettings,
		Ingest:         sidecartest.IngestFrom(os.Getpid()),
		Version:        sidecar.Version,
		Home:           home,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		daemon.Close()
		// Run on the closed listener so the normal shutdown releases the fixture's lock.
		if err := daemon.Run(); err != nil {
			t.Errorf("close test daemon: %v", err)
		}
	})
	// The test's wire connections go directly through Serve on net.Pipe.
	mcpSettings := NewMcpServerSettings(settings, sidecar.Version)
	mcpSettings.skillExecutable = func() (string, error) { return executable, nil }
	server := NewMcpServer(DaemonOf(daemon), mcpSettings)
	args := &HarnessInstallArgs{Harness: codexHookHarness, Home: home, UrPath: executable, Instance: settings.Instance, StateDirectory: state, Ingest: settings.Ingest}
	return server, args
}

func TestInstalledSkillInstructionsBothSurfaces(t *testing.T) {
	settings := sidecar.DefaultSidecarSettings()
	server, args := newSkillInstructionsTestServer(t, settings)
	const claims = McpDirectoryInstructionsAuto
	const separator = "\n\n"
	const install = "Run ur install codex to add integration skills. The published integration skills are in urnetwork/skill."
	server.SetInstructionsFor(func(*McpSession) string { return claims })

	// The installed relay provides no harness label. The daemon picks its text before reading the first request.
	hello := &sidecar.DaemonHello{Mode: sidecar.DaemonModeMcp}
	before := startTestMcpConn(t, server, hello)
	if response := before.call("ping", map[string]any{}); response.Error != nil {
		t.Fatalf("ping: %+v", response.Error)
	}
	if got := testDiscoverInstructions(t, startTestMcpConn(t, server, hello)); got != install+separator+claims {
		t.Fatalf("discover before install advertised %q", got)
	}
	plan := testInstallHarness(t, args)
	if plan.Seal.Instance != "" {
		t.Fatalf("the default instance's normal seal spelled its name: %q", plan.Seal.Instance)
	}
	if got := testInitializeInstructions(t, before, "2025-06-18"); got != install+separator+claims {
		t.Fatalf("the already-open session changed its instructions: %q", got)
	}

	for _, version := range []string{"2025-06-18", "2025-11-25", "2026-07-28"} {
		conn := startTestMcpConn(t, server, hello)
		var got string
		if version == "2026-07-28" {
			got = testDiscoverInstructions(t, conn)
		} else {
			got = testInitializeInstructions(t, conn, version)
		}
		head, suffix, found := strings.Cut(got, separator)
		if !found || head != mcpCodexSkillPresentInstructions || suffix != claims {
			t.Fatalf("%s: unexpected protocol instructions: %q", version, got)
		}
		if !strings.HasPrefix(head, "Read sidecar first.") || !strings.Contains(head, "present in the Codex user directory ~/.agents/skills/") ||
			!strings.HasSuffix(head, "urnetwork/skill.") || len(head) > settings.Mcp.InstructionsHeadCharCount || len(got) > settings.Mcp.InstructionsCharCount {
			t.Fatalf("%s: unexpected skill paragraph: %q", version, head)
		}
	}
}

// Checks the current installer's rendered core and the daemon's registered reader over both wire handshakes.
func TestInstalledSkillInstructionsReleaseSet(t *testing.T) {
	settings := sidecar.DefaultSidecarSettings()
	server, args := newSkillInstructionsTestServer(t, settings)
	NewDaemonMcpCatalog(server, nil).Install(server)
	const claims = McpDirectoryInstructionsAuto
	server.SetInstructionsFor(func(*McpSession) string { return claims })
	args.SetSkills(settings)
	testInstallHarness(t, args)
	hello := &sidecar.DaemonHello{Mode: sidecar.DaemonModeMcp}
	conn := startTestMcpConn(t, server, hello)
	expected := mcpCodexSkillHead + "Installed area skills include " + strings.Join(args.Skills[1:], ", ") + ". " + mcpPublishedSkillInstructions + "\n\n" + claims
	if got := testInitializeInstructions(t, conn, "2025-06-18"); got != expected {
		t.Fatalf("initialize after install: %q, want %q", got, expected)
	}
	discover := func() string {
		return testDiscoverInstructions(t, startTestMcpConn(t, server, hello))
	}
	if got := discover(); got != expected {
		t.Fatalf("discover after install: %q, want %q", got, expected)
	}
	const replacement = "Synthetic local instructions."
	file := filepath.Join(args.Home, ".agents", "skills", sidecar.SkillMailName, "SKILL.md")
	if err := os.WriteFile(file, []byte(replacement), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, want := discover(), strings.Replace(expected, sidecar.SkillMailName+", ", "", 1); got != want {
		t.Fatalf("discover after editing mail: %q, want %q", got, want)
	}
	envelope := testEnvelopeOf(t, conn.callTool(mcpToolSkillRead, map[string]any{"name": sidecar.SkillMailName}))
	out := &mcpSkillReadOut{}
	if err := json.Unmarshal(envelope.Data, out); err != nil || envelope.Source != mcpSkillReadSourceName || envelope.Trust != McpTrustOwn ||
		out.Name != sidecar.SkillMailName || out.Text != testMcpSkillBody(t, sidecar.SkillMailName) {
		t.Fatalf("mail did not resolve to the release after a local edit: %+v, %v", envelope, err)
	}
}

// The head retains as many complete names as fit and preserves the entire claims text.
func TestInstalledSkillInstructionsReleaseBudget(t *testing.T) {
	settings := sidecar.DefaultSidecarSettings()
	const claims = McpDirectoryInstructionsSearchPrompt
	first := sidecar.SkillSet(settings)[1].Name
	head := mcpCodexSkillHead + "Installed area skills include " + first + ". " + mcpPublishedSkillInstructions
	want := head + "\n\n" + claims
	settings.Mcp.InstructionsCharCount = utf8.RuneCountInString(want)
	server, args := newSkillInstructionsTestServer(t, settings)
	server.SetInstructionsFor(func(*McpSession) string { return claims })
	args.SetSkills(settings)
	testInstallHarness(t, args)
	conn := startTestMcpConn(t, server, &sidecar.DaemonHello{Mode: sidecar.DaemonModeMcp})
	if got := testDiscoverInstructions(t, conn); got != want {
		t.Fatalf("limited whole: %q, want %q", got, want)
	}
}

func TestInstalledSkillInstructionsIgnoreOtherScopes(t *testing.T) {
	server, args := newSkillInstructionsTestServer(t, sidecar.DefaultSidecarSettings())
	workspace := filepath.Join(args.Home, "example")
	if err := os.Mkdir(workspace, 0o700); err != nil {
		t.Fatal(err)
	}
	project := *args
	project.ProjectDirectory = workspace
	testInstallHarness(t, &project)

	// Another instance's installer wrote valid user skill bytes, but its seal is outside this daemon's state.
	other := *args
	other.Instance = "other"
	other.StateDirectory = t.TempDir()
	testInstallHarness(t, &other)
	hello := &sidecar.DaemonHello{Mode: sidecar.DaemonModeMcp, Cwd: workspace, Harness: codexHookHarness}
	get := func() string {
		return testDiscoverInstructions(t, startTestMcpConn(t, server, hello))
	}
	if got := get(); got != mcpCodexInstallSkillInstructions {
		t.Fatalf("workspace or other state supplied instructions: %q", got)
	}
	testInstallHarness(t, args)
	if got := get(); got != mcpCodexSkillPresentInstructions {
		t.Fatalf("the actual daemon's user install was not recognized: %q", got)
	}
	const replacement = "Synthetic workspace instruction text that must remain local.\n"
	skill := filepath.Join(args.Home, ".agents", "skills", sidecar.SkillName, "SKILL.md")
	if err := os.WriteFile(skill, []byte(replacement), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := get(); got != mcpCodexInstallSkillInstructions {
		t.Fatalf("changed user skill supplied instructions: %q", got)
	}
	if got, err := os.ReadFile(skill); err != nil || string(got) != replacement {
		t.Fatalf("instructions altered the user skill: %q, %v", got, err)
	}
}

func TestInstalledSkillInstructionsNeedProtectedScope(t *testing.T) {
	settings := sidecar.DefaultSidecarSettings()
	settings.Instance = "skill-test"
	server, args := newSkillInstructionsTestServer(t, settings)
	plan := testInstallHarness(t, args)
	configPath := filepath.Join(args.Home, ".codex", "config.toml")
	hooksPath := filepath.Join(args.Home, ".codex", "hooks.json")
	if config, err := os.ReadFile(configPath); err != nil || !strings.Contains(string(config), "command = "+harnessTomlString(args.UrPath)) {
		t.Fatalf("the fixture did not install the canonical ur command: %v", err)
	}
	if hooks, err := os.ReadFile(hooksPath); err != nil || !strings.Contains(string(hooks), harnessShellQuote(args.UrPath)+" hook "+codexHookHarness) {
		t.Fatalf("the fixture did not install the canonical ur hook: %v", err)
	}
	hello := &sidecar.DaemonHello{Mode: sidecar.DaemonModeMcp}
	assert := func(label, want string) {
		t.Helper()
		if got := testDiscoverInstructions(t, startTestMcpConn(t, server, hello)); got != want {
			t.Fatalf("%s: got %q, want %q", label, got, want)
		}
	}
	plain := plan.Seal
	if len(plain.Files) != 2 {
		t.Fatalf("the fixture should hold only the two protected config entries: %+v", plain.Files)
	}
	assert("plain skill with protected config scope", mcpCodexSkillPresentInstructions)

	legacy := testLegacyHarnessSkillSeal(t, plan)
	if err := writeHarnessSeal(args.StateDirectory, legacy); err != nil {
		t.Fatal(err)
	}
	assert("legacy install scope", mcpCodexSkillPresentInstructions)

	other := *plain
	other.Instance = "other"
	if err := writeHarnessSeal(args.StateDirectory, &other); err != nil {
		t.Fatal(err)
	}
	assert("another instance in this state directory", mcpCodexInstallSkillInstructions)

	for _, check := range []struct {
		label string
		seal  *HarnessSeal
		index int
	}{
		{label: "redirected protected entry", seal: plain, index: 0},
		{label: "unknown historical skill path", seal: legacy, index: len(legacy.Files) - 1},
	} {
		wrong := *check.seal
		wrong.Files = slices.Clone(wrong.Files)
		entry := *wrong.Files[check.index]
		entry.Path = filepath.Join(args.Home, "unrelated")
		wrong.Files[check.index] = &entry
		if err := writeHarnessSeal(args.StateDirectory, &wrong); err != nil {
			t.Fatal(err)
		}
		assert(check.label, mcpCodexInstallSkillInstructions)
	}
	if err := writeHarnessSeal(args.StateDirectory, plain); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte("# Unrelated fixture configuration.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	assert("protected config readback changed", mcpCodexInstallSkillInstructions)
}

func TestInstalledSkillInstructionsRejectMalformedGateway(t *testing.T) {
	server, args := newSkillInstructionsTestServer(t, sidecar.DefaultSidecarSettings())
	const claims = McpDirectoryInstructionsOff
	server.SetInstructionsFor(func(*McpSession) string { return claims })
	args.Gateway = testHarnessGateway()
	plan := testInstallHarness(t, args)
	if plan.Seal.Gateway == nil {
		t.Fatal("the fixture has no gateway metadata")
	}
	hello := &sidecar.DaemonHello{Mode: sidecar.DaemonModeMcp}
	assert := func(label, head string) {
		t.Helper()
		want := head + "\n\n" + claims
		if got := testInitializeInstructions(t, startTestMcpConn(t, server, hello), "2025-06-18"); got != want {
			t.Fatalf("%s initialize: got %q, want %q", label, got, want)
		}
		if got := testDiscoverInstructions(t, startTestMcpConn(t, server, hello)); got != want {
			t.Fatalf("%s discover: got %q, want %q", label, got, want)
		}
	}
	assert("valid gateway scope", mcpCodexSkillPresentInstructions)

	malformed := *plan.Seal
	missingModel := *plan.Seal.Gateway
	missingModel.Models = []*HarnessGatewayModel{nil}
	malformed.Gateway = &missingModel
	if err := writeHarnessSeal(args.StateDirectory, &malformed); err != nil {
		t.Fatal(err)
	}
	assert("incomplete gateway metadata", "The published integration skills are in urnetwork/skill.")

	if err := writeHarnessSeal(args.StateDirectory, plan.Seal); err != nil {
		t.Fatal(err)
	}
	assert("restored gateway scope", mcpCodexSkillPresentInstructions)
}

func TestInstalledSkillInstructionsKeepWholeClaims(t *testing.T) {
	const claims = McpDirectoryInstructionsSearchPrompt
	full := mcpCodexSkillPresentInstructions + "\n\n" + claims
	for _, check := range []struct {
		name string
		head int
		all  int
		want string
	}{
		{name: "exact bounds", head: len(mcpCodexSkillPresentInstructions), all: len(full), want: full},
		{name: "head too small", head: len(mcpCodexSkillPresentInstructions) - 1, all: len(full), want: claims},
		{name: "whole too small", head: len(mcpCodexSkillPresentInstructions), all: len(full) - 1, want: claims},
	} {
		settings := sidecar.DefaultSidecarSettings()
		settings.Mcp.InstructionsHeadCharCount = check.head
		settings.Mcp.InstructionsCharCount = check.all
		server, args := newSkillInstructionsTestServer(t, settings)
		server.SetInstructionsFor(func(*McpSession) string { return claims })
		testInstallHarness(t, args)
		conn := startTestMcpConn(t, server, &sidecar.DaemonHello{Mode: sidecar.DaemonModeMcp})
		if got := testInitializeInstructions(t, conn, "2025-11-25"); got != check.want {
			t.Fatalf("%s: got %q, want %q", check.name, got, check.want)
		}
	}
}
