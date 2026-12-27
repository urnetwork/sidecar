//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Match each synthetic hook to its authenticated relay across both protocol revisions.
package mcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// Only the authenticated handshake is exercised here. Actual offer writes
// require a registered session, approved delivery path and a member device.
type testAttachedRelayNetwork struct{ *fakeMcpNetwork }

// No live session or release is configured on this host.
func (self *testAttachedRelayNetwork) NewAttachedHarnessHost() (*sidecar.AttachedHarnessHost, error) {
	return &sidecar.AttachedHarnessHost{}, nil
}

// Drive both handshake forms over the daemon's real MCP transport and
// match the independently spawned hook to the same process and session.
func TestAttachedSessionHandshakes(t *testing.T) {
	for _, binary := range []string{"claude", "codex", "grok", "agy", "copilot", "gemini"} {
		for _, revision := range []string{"2025-11-25", "2026-07-28"} {
			testAttachedSessionHandshake(t, binary, revision)
		}
	}
}

// A payload cannot invent the identity of a relay that is no longer alive.
func testAttachedSessionHandshake(t *testing.T, binary, revision string) {
	t.Helper()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	table := sidecartest.NewFakeProcessTable(clock)
	daemon := newFakeMcpDaemon()
	networkId, network := daemon.host(t, sidecar.SidecarStateOnline, clock)
	daemon.hostNetwork(networkId, &testAttachedRelayNetwork{fakeMcpNetwork: network})
	settings := NewMcpServerSettings(sidecar.DefaultSidecarSettings(), sidecar.Version)
	settings.Clock, settings.Processes = clock, table
	server := NewMcpServer(daemon, settings)
	var hookProcess sidecar.ProcessIdentity
	var hookSession string
	harness, err := computetest.NewFakeAttachedHarness(table, binary, "base", func(hello *sidecar.DaemonHello, payload []byte) error {
		hookProcess = server.binder.callerProcessOf(hello).harness
		adapter, ok := HookAdapterFor(hello.Harness)
		if !ok {
			t.Fatal(binary, "missing hook reader")
		}
		event, err := adapter.Parse(payload, settings.Ingest)
		if err != nil {
			return err
		}
		hookSession = event.SessionId
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer harness.Close()
	conn := startTestMcpConn(t, server, harness.Hello)
	var response *testMcpResponse
	if revision == "2026-07-28" {
		meta := testMcpLatestMeta()
		meta[gomcp.MetaKeyClientInfo] = harness.ClientInfo()
		response = conn.call("server/discover", map[string]any{"_meta": meta})
	} else {
		response = conn.call("initialize", map[string]any{
			"protocolVersion": revision, "capabilities": map[string]any{}, "clientInfo": harness.ClientInfo(),
		})
	}
	if response.Error != nil {
		t.Fatalf("%s %s handshake: %v", binary, revision, response.Error)
	}
	if revision != "2026-07-28" {
		if err := conn.send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`); err != nil {
			t.Fatal(err)
		}
	}
	relay, kept := func() (*sidecar.AttachedHarnessRelay, string) {
		server.attached.stateLock.Lock()
		defer server.attached.stateLock.Unlock()
		if len(server.attached.relays) != 1 {
			return nil, ""
		}
		for session, relay := range server.attached.relays {
			session.stateLock.Lock()
			defer session.stateLock.Unlock()
			return relay, session.harnessVersion
		}
		return nil, ""
	}()
	if relay == nil || relay.Binary != binary || relay.NetworkId != networkId || relay.Process != harness.Process().Identity ||
		relay.Agent != "base" || relay.Version != harness.Version || relay.Client != harness.Client || !relay.Current() ||
		kept != harness.Version {
		t.Fatalf("%s %s did not authenticate the expected relay", binary, revision)
	}
	data, err := os.ReadFile(filepath.Join("..", "testdata", "harness", "attached", binary, "fake-turn.json"))
	if err != nil {
		t.Fatal(err)
	}
	var trace struct {
		Event json.RawMessage `json:"event"`
	}
	if err := json.Unmarshal(data, &trace); err != nil {
		t.Fatal(err)
	}
	if err := harness.Hook(trace.Event); err != nil {
		t.Fatal(err)
	}
	if hookProcess != relay.Process || hookSession != "fake-session" {
		t.Fatalf("%s %s mismatched hook", binary, revision)
	}
	table.SpawnPid(relay.Process.Pid, 1, binary)
	if relay.Current() {
		t.Fatalf("%s %s accepted a reused pid", binary, revision)
	}
}
