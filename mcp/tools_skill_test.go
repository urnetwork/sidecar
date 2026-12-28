//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

// skill_read over MCP (tools_skill.go): each skill of the release's set read byte for byte as ur install renders it,
// trusted own with the release as its source, recording nothing and tainting nothing; support's only with its switch
// on; an unknown name refused with a constant text; name its only argument; and the call answered while the session's
// network is Locked or Unenrolled, when a networked tool is refused.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The body after a golden's front matter, as SkillRead answers it.
func testMcpSkillBody(t *testing.T, name string) string {
	t.Helper()
	file := name + ".md"
	switch name {
	case sidecar.SkillName:
		file = "sidecar.installed.md"
	case sidecar.SupportSkillName:
		data, err := os.ReadFile(filepath.Join("..", "skill", name, "SKILL.md"))
		if err != nil {
			t.Fatal(err)
		}
		return testMcpSkillAfterFrontMatter(t, string(data))
	}
	data, err := os.ReadFile(filepath.Join("..", "testdata", "skill", file))
	if err != nil {
		t.Fatal(err)
	}
	return testMcpSkillAfterFrontMatter(t, string(data))
}

// Extracts the expected body independently of the release renderer.
func testMcpSkillAfterFrontMatter(t *testing.T, text string) string {
	t.Helper()
	parts := strings.SplitN(text, "---\n", 3)
	if len(parts) != 3 || parts[0] != "" {
		t.Fatal("no front matter")
	}
	return parts[2]
}

// The env with skill_read over settings' set.
func newTestMcpSkillEnv(t *testing.T, settings *McpServerSettings) *testToolEnv {
	t.Helper()
	return newTestToolEnvWith(t, func(catalog *McpCatalog) { addSkillReadTool(catalog, settings) })
}

// One read's answer, failing on a refusal or a tag that is not the release's.
func testMcpSkillRead(t *testing.T, env *testToolEnv, conn *testMcpConn, name string) string {
	t.Helper()
	envelope := testEnvelopeOf(t, env.callTool(conn, "2025-06-18", mcpToolSkillRead, map[string]any{"name": name}))
	if envelope.Trust != McpTrustOwn || envelope.Source != mcpSkillReadSourceName || envelope.Truncated {
		t.Fatalf("%s: trust %s, source %q, truncated %t", name, envelope.Trust, envelope.Source, envelope.Truncated)
	}
	out := &mcpSkillReadOut{}
	if err := json.Unmarshal(envelope.Data, out); err != nil || out.Name != name {
		t.Fatalf("%s: %s (%v)", name, envelope.Data, err)
	}
	return out.Text
}

// Checks the selected bodies and the core inventory with support enabled, disabled, and a reduced selection.
func TestSkillReadMcp(t *testing.T) {
	env := newTestMcpSkillEnv(t, &McpServerSettings{})
	conn := env.conn("2025-06-18")
	set := sidecar.SkillSet(nil)
	if len(set) < 2 {
		t.Fatal("the default set holds no area skill")
	}
	for _, skill := range set {
		if got := testMcpSkillRead(t, env, conn, skill.Name); got != testMcpSkillBody(t, skill.Name) {
			t.Errorf("%s: the body differs from its installed rendering", skill.Name)
		}
	}
	for _, name := range []string{sidecar.SupportSkillName, "sidecar-not-installed", "../sidecar-git/SKILL.md", "SIDECAR-GIT"} {
		wantMcpError(t, env.callTool(conn, "2025-06-18", mcpToolSkillRead, map[string]any{"name": name}),
			McpCodeInvalidArguments, "no skill of that name in this release's set")
	}
	if len(env.sink.calls) != 0 || env.network.runs.Tainted(env.runId) {
		t.Fatalf("a read recorded %d calls or tainted the run", len(env.sink.calls))
	}

	support := sidecar.DefaultSupportSettings()
	support.ServiceEnabled = true
	switchedOn := newTestMcpSkillEnv(t, &McpServerSettings{Support: support})
	onConn := switchedOn.conn("2025-06-18")
	if got := testMcpSkillRead(t, switchedOn, onConn, sidecar.SupportSkillName); got != testMcpSkillBody(t, sidecar.SupportSkillName) {
		t.Error("support's body differs with the switch on")
	}
	// the core read first lists every other skill of the daemon's set by name, support's with its switch on (the
	// tool's description stays constant, D-MCP-3, so this list is where an agent finds the names)
	core := testMcpSkillRead(t, switchedOn, onConn, sidecar.SkillName)
	for _, skill := range sidecar.SkillSet(&sidecar.SidecarSettings{Support: support})[1:] {
		if !strings.Contains(core, "\n- Read `"+skill.Name+"` ") {
			t.Errorf("the core does not list %s", skill.Name)
		}
	}
	if strings.Contains(testMcpSkillRead(t, env, conn, sidecar.SkillName), sidecar.SupportSkillName) {
		t.Error("the core lists support with its switch off")
	}

	trimmed := sidecar.DefaultSkillSettings()
	trimmed.Installed = []string{sidecar.SkillName, sidecar.SkillGitName}
	release := newTestMcpSkillEnv(t, &McpServerSettings{Skill: trimmed})
	releaseConn := release.conn("2025-06-18")
	testMcpSkillRead(t, release, releaseConn, sidecar.SkillGitName)
	wantMcpError(t, release.callTool(releaseConn, "2025-06-18", mcpToolSkillRead, map[string]any{"name": sidecar.SkillModelsName}), McpCodeInvalidArguments, "no skill of that name")
	wantMcpError(t, release.callTool(releaseConn, "2025-06-18", mcpToolSkillRead, map[string]any{"name": sidecar.SkillMailName}),
		McpCodeInvalidArguments, "no skill of that name")
}

// name is the one argument: a network, a profile or a path is refused, as is a name that is no string.
func TestSkillReadMcpTakesOnlyAName(t *testing.T) {
	env := newTestMcpSkillEnv(t, &McpServerSettings{})
	conn := env.conn("2025-06-18")
	for _, arguments := range []any{
		map[string]any{},
		map[string]any{"name": ""},
		map[string]any{"name": 1},
		map[string]any{"name": nil},
		map[string]any{"name": "sidecar", "network": env.networkId.String()},
		map[string]any{"name": "sidecar", "profile": "managing"},
		map[string]any{"name": "sidecar", "path": "SKILL.md"},
	} {
		response := env.callTool(conn, "2025-06-18", mcpToolSkillRead, arguments)
		if response.Error == nil || response.Error.Code != McpCodeInvalidArguments {
			t.Errorf("arguments %v were taken: %s", arguments, response.Result)
		}
	}
}

// A release read resolves no network: it answers while the session's network is Locked or Unenrolled, when a tool that
// needs the network is refused naming what the person runs.
func TestSkillReadMcpAnswersWithoutANetwork(t *testing.T) {
	env := newTestMcpSkillEnv(t, &McpServerSettings{})
	conn := env.conn("2025-06-18")
	for _, state := range []sidecar.SidecarState{sidecar.SidecarStateLocked, sidecar.SidecarStateUnenrolled} {
		env.network.setState(state)
		if got := testMcpSkillRead(t, env, conn, sidecar.SkillGitName); got != testMcpSkillBody(t, sidecar.SkillGitName) {
			t.Errorf("%v: the body differs", state)
		}
		wantMcpError(t, env.callTool(conn, "2025-06-18", "test_read", map[string]any{"text": "x"}), McpCodeFailedPrecondition, "")
	}
	env.network.setState(sidecar.SidecarStateOnline)

	// a daemon hosting no network: a networked call names ur login, the read answers
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	server := newTestMcpServer(newFakeMcpDaemon(), clock)
	// the core's golden lists no support skill, which the release's own switch adds (36af8ca5fa)
	server.settings.Support.ServiceEnabled = false
	catalog := NewMcpCatalog(server.settings.Mcp, clock, &testCallSink{})
	addSkillReadTool(catalog, server.settings)
	catalog.Install(server)
	installTestEcho(server)
	bare := startTestMcpConn(t, server, &sidecar.DaemonHello{Mode: sidecar.DaemonModeMcp})
	bare.initialize("2025-11-25")
	wantMcpError(t, bare.callTool("test_echo", map[string]any{"text": "x"}), McpCodeFailedPrecondition, "ur login")
	response := bare.callTool(mcpToolSkillRead, map[string]any{"name": sidecar.SkillName})
	envelope := testEnvelopeOf(t, response)
	out := &mcpSkillReadOut{}
	if err := json.Unmarshal(envelope.Data, out); err != nil || out.Text != testMcpSkillBody(t, sidecar.SkillName) {
		t.Fatalf("with no network the core reads %s (%v)", envelope.Data, err)
	}
}
