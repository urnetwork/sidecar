//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"bytes"
	"testing"

	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/urnetwork/sidecar"
)

// Requesting the channel never enables it on a release whose own
// conformance has not passed. An ordinary server template stays plain.
func TestAttachedClaudeChannelOptIn(t *testing.T) {
	relay := &sidecar.AttachedHarnessRelay{Binary: "claude", Client: "claude-code", Version: "2.1.334"}
	input := &gomcp.InitializeParams{ClientInfo: &gomcp.Implementation{Name: relay.Client, Version: relay.Version}, ProtocolVersion: "2025-11-25",
		Capabilities: &gomcp.ClientCapabilities{Experimental: map[string]any{"claude/channel": map[string]any{"server": urMcpServerName}}}}
	if !claudeChannelRequested(input, relay) {
		t.Fatal("explicit opt-in refused")
	}
	if sidecar.AttachedDeliveryEnabled("claude", "2.1.123456", "channel") {
		t.Fatal("preview path unexpectedly enabled")
	}
	input.ProtocolVersion = "2026-07-28"
	if claudeChannelRequested(input, relay) {
		t.Fatal("channel on discovery client")
	}
	input.ProtocolVersion = "2025-11-25"
	input.Capabilities.Experimental["claude/channel"] = map[string]any{"server": "other"}
	if claudeChannelRequested(input, relay) {
		t.Fatal("channel named another server")
	}
	source := &gomcp.InitializeResult{Capabilities: &gomcp.ServerCapabilities{Experimental: map[string]any{"test": true}}}
	out := claudeChannelResult(source)
	if out.Capabilities.Experimental["claude/channel"] == nil || len(source.Capabilities.Experimental) != 1 || out.Capabilities == source.Capabilities {
		t.Fatal("shared capability escaped")
	}
}

// One notification per line even with a newline in a task. Do not send
// partial, oversized or stale notifications.
func TestAttachedClaudeChannelOutput(t *testing.T) {
	b := &bytes.Buffer{}
	writer := &mcpStreamWriter{writer: b}
	send := func(limit int64) error {
		return writer.channelNotification("notifications/claude/channel", map[string]string{"content": "a\nb"}, limit)
	}
	if send(1) == nil || b.Len() != 0 {
		t.Fatal("partial push")
	}
	if err := send(1024); err != nil || b.String() != `{"jsonrpc":"2.0","method":"notifications/claude/channel","params":{"content":"a\nb"}}`+"\n" {
		t.Fatal(b.String(), err)
	}
	old := b.String()
	writer.Close()
	if send(1024) == nil || b.String() != old {
		t.Fatal("closed stream used")
	}
}
