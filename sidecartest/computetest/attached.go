//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Pair each supported harness with its pinned client identity in a fake process tree.
package computetest

import (
	"errors"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A synthetic harness with a real relay hello and hook ancestry on the
// shared process table. The process owns the relay for both MCP revisions.
type FakeAttachedHarness struct {
	*sidecartest.FakeHarness
	Hello   *sidecar.DaemonHello
	Client  string
	Version string
	table   *sidecartest.FakeProcessTable
}

// Spawn the entry installed for an attached session. Never fall back
// to another client's shape when a binary is unknown.
func NewFakeAttachedHarness(table *sidecartest.FakeProcessTable, binary, agent string, sink sidecartest.FakeHookSink) (*FakeAttachedHarness, error) {
	var client, version string
	switch binary {
	case "claude":
		client, version = "claude-code", "2.1.334"
	case "codex":
		client, version = "codex-mcp-client", "0.172.0"
	case "grok":
		client, version = "grok-shell-synthetic", "1.0.97"
	case "agy":
		client, version = "antigravity-client", "1.5.24"
	case "gemini":
		client, version = "gemini-cli-mcp-client", "0.71.1"
	case "copilot":
		client, version = "copilot-cli", "1.0.118"
	default:
		return nil, errors.New("unknown attached harness")
	}
	if table == nil || agent == "" || sink == nil {
		return nil, errors.New("missing attached session")
	}
	harness := sidecartest.NewFakeHarness(table, 1, binary, "/tmp/sidecartest/attached", sink)
	return &FakeAttachedHarness{FakeHarness: harness, Hello: harness.RelayHello(agent), Client: client, Version: version, table: table}, nil
}

// Keep the identity independent of the revision's clientInfo envelope.
func (self *FakeAttachedHarness) ClientInfo() map[string]any {
	return map[string]any{"name": self.Client, "version": self.Version}
}

// End the relay and its parent process.
func (self *FakeAttachedHarness) Close() {
	self.table.Exit(int(self.Hello.PeerPid))
	self.FakeHarness.Exit()
}
