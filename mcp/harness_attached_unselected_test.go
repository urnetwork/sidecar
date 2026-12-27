//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package mcp

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A session on a computer with two networks and no selection opens no relay, and `ur status` gets one line naming the
// harness and the reason; with one network there is a relay and no line, and none is left once the session ends.
func TestAttachedRefusalsNameTheMissingSelection(t *testing.T) {
	for _, networkCount := range []int{1, 2} {
		clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
		table := sidecartest.NewFakeProcessTable(clock)
		daemon := newFakeMcpDaemon()
		for range networkCount {
			networkId, network := daemon.host(t, sidecar.SidecarStateOnline, clock)
			daemon.hostNetwork(networkId, &testAttachedRelayNetwork{fakeMcpNetwork: network})
		}
		settings := NewMcpServerSettings(sidecar.DefaultSidecarSettings(), sidecar.Version)
		settings.Clock, settings.Processes = clock, table
		server := NewMcpServer(daemon, settings)
		harness, err := computetest.NewFakeAttachedHarness(table, "claude", "base", func(*sidecar.DaemonHello, []byte) error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		defer harness.Close()
		conn := startTestMcpConn(t, server, harness.Hello)
		if response := conn.call("initialize", map[string]any{
			"protocolVersion": "2025-11-25", "capabilities": map[string]any{}, "clientInfo": harness.ClientInfo(),
		}); response.Error != nil {
			t.Fatalf("%d networks: initialize: %v", networkCount, response.Error)
		}
		relayCount := func() int {
			server.attached.stateLock.Lock()
			defer server.attached.stateLock.Unlock()
			return len(server.attached.relays)
		}
		lines := server.AttachedRefusals()
		if networkCount == 1 {
			if len(lines) != 0 || relayCount() != 1 {
				t.Fatalf("one network: %d relays and the lines %q", relayCount(), lines)
			}
			continue
		}
		if relayCount() != 0 || len(lines) != 1 || !strings.HasPrefix(lines[0], "MCP:        claude relay ") ||
			!strings.Contains(lines[0], "offers no models: several networks: name one of") || !strings.Contains(lines[0], "the project's .ur") {
			t.Fatalf("two networks: %d relays and the lines %q", relayCount(), lines)
		}
		conn.conn.Close()
		<-conn.served
		if lines := server.AttachedRefusals(); len(lines) != 0 {
			t.Fatalf("an ended session left the lines %q", lines)
		}
	}
}
