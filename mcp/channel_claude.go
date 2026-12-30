//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// Claude's research-preview channel rides only the requesting legacy
// MCP connection. Keep the shared server's other clients unchanged.
package mcp

import (
	"encoding/json"
	"io"
	"maps"

	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/urnetwork/sidecar"
)

// A local message is framed as a server notification on the established
// stream. The transport serializes each full JSON line with normal replies.
func (self *mcpStreamWriter) channelNotification(method string, value any, maximum int64) error {
	data, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": method, "params": value})
	if err != nil || int64(len(data))+1 > maximum {
		return errHookTaskUnavailable
	}
	line := append(data, '\n')
	n, err := self.Write(line)
	if err == nil && n != len(line) {
		return io.ErrShortWrite
	}
	return err
}

// A client must have enabled the named channel. Neither its name
// alone nor an offer on a different request can opt this session in.
func claudeChannelRequested(params *gomcp.InitializeParams, relay *sidecar.AttachedHarnessRelay) bool {
	if params == nil || params.ClientInfo == nil || params.Capabilities == nil ||
		params.ProtocolVersion != "2025-11-25" || relay == nil || relay.Binary != "claude" ||
		relay.Version != params.ClientInfo.Version || relay.Client != params.ClientInfo.Name || !sidecar.AttachedHarnessClient(relay.Binary, relay.Client) {
		return false
	}
	channel, ok := params.Capabilities.Experimental["claude/channel"].(map[string]any)
	return ok && channel["server"] == urMcpServerName
}

// Copy both capabilities and their map. A shared SDK implementation
// must never advertise a peer's channel back to another session.
func claudeChannelResult(result *gomcp.InitializeResult) *gomcp.InitializeResult {
	out := *result
	caps := *result.Capabilities
	caps.Experimental = maps.Clone(result.Capabilities.Experimental)
	if caps.Experimental == nil {
		caps.Experimental = map[string]any{}
	}
	caps.Experimental["claude/channel"] = map[string]any{}
	caps.Experimental["claude/channel/permission"] = map[string]any{}
	out.Capabilities = &caps
	return &out
}

// Build a notifier only for an enrolled session after its authenticated
// handshake. An unrelated or unconfirmed release gets its ordinary MCP
// result unchanged.
func (self *McpServer) claudeNotifier(session *McpSession, request gomcp.Request, answer gomcp.Result, relay *sidecar.AttachedHarnessRelay) func(string) error {
	params, ok := request.GetParams().(*gomcp.InitializeParams)
	result, accepted := answer.(*gomcp.InitializeResult)
	if !ok || !accepted || result == nil || result.Capabilities == nil || result.ProtocolVersion != "2025-11-25" || session.attachedWriter == nil ||
		!claudeChannelRequested(params, relay) || !sidecar.AttachedDeliveryEnabled(relay.Binary, relay.Version, "channel") {
		return nil
	}
	return func(text string) error {
		return session.attachedWriter.channelNotification("notifications/claude/channel", map[string]string{"content": text}, self.settings.RequestByteCount)
	}
}

// No channel bit escapes its own stream. Keep the SDK's shared server
// and generic capability template immutable.
func (self *McpServer) claudeResult(session *McpSession, answer gomcp.Result) gomcp.Result {
	result, ok := answer.(*gomcp.InitializeResult)
	if !ok || result == nil || result.Capabilities == nil {
		return answer
	}
	self.attached.stateLock.Lock()
	defer self.attached.stateLock.Unlock()
	relay := self.attached.relays[session]
	if relay == nil || relay.Channel == nil {
		return answer
	}
	return claudeChannelResult(result)
}
