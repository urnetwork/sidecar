//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// listeners_list over MCP (DESIGN-COMPUTE §15.2, §26.9; R-LSTN-8, D-LSTN-8, IC-7, IC-16; Q-LSTN-7; LSTN-M13-15): the
// network's lists as an external harness's model may read them, answered by the session's network's listeners component
// (sidecar.ListenersComponent.ToolList), the one the Harness's listeners_list reads too, so a Claude Code, Codex or
// Cursor session reads the same arguments, tokens and refusals as a Harness agent:
//
//	tier      R: a read of the network's lists and this device's own evaluation, which opens nothing (Q-LSTN-7)
//	tokens    each description a token of the listing device's words with its writer, as data and tainting nothing, as
//	          MCP's §20.6 identifier fields go, under the member's trust; anything past the token rule reads
//	          "(description withheld)"
//	include   untrusted: include taints the session's run first, write-ahead (McpResult.Untrusted), then returns each
//	          description whole, fenced in MCP's markers (McpResult.Fence); the call fails where the taint does, and
//	          nothing is read for it
//	enclave   an enclave's agents' container socket runs every call as a tainted run's by its own rule (§11.10); the
//	          reachable_only an enclave's Harness always sets is not set here until that socket lands (LSTN-M14-01)
//
// Its row in §16.5's design table is CSURF-M11-02's, registered here and still listed unbuilt until the review phase
// prunes the list (CONTRACTS C-29). Errors are constant texts by code, never a name or a description (I-13).

package mcp

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar"
)

// The source a result names.
const mcpListenersSourceName = "listeners"

// What listeners_list reaches the network through: *sidecar.Sidecar.
type mcpListenersNetwork interface {
	Listeners() (*sidecar.ListenersComponent, error)
}

// The refusals, each a constant text by code.
var (
	errMcpListenersUnavailable = NewMcpError(McpCodeUnavailable,
		"the network's listeners cannot be read from this daemon now: run ur listeners in your own terminal", true)
	errMcpListenersArguments = NewMcpError(McpCodeInvalidArguments,
		"the arguments do not fit the tool: untrusted is withhold or include", false)
	errMcpListenersNotFound = NewMcpError(McpCodeInvalidArguments,
		"no device of that name or id in this network: call listeners_list with no sidecar to see them", false)
	errMcpListenersTaint = NewMcpError(McpCodeFailed,
		"the run's taint could not be written, so no description is returned whole", true)
)

// Registers listeners_list on the daemon's catalog.
func init() {
	registerMcpTools(func(catalog *McpCatalog, server *McpServer) {
		addListenersTool(catalog)
	})
}

// Registers listeners_list on catalog.
func addListenersTool(catalog *McpCatalog) {
	AddTool(catalog, &McpToolSpec[sidecar.ListenersToolArgs]{
		Name:        sidecar.ListenersToolName,
		Tier:        McpTierRead,
		Description: sidecar.ListenersToolDescription,
		// the lists are every admitted sidecar's to read (§26.6), and the badges this device's own evaluation
		Access: func(call *McpCall, in *sidecar.ListenersToolArgs) ([]McpAccess, error) { return nil, nil },
	}, mcpListenersList)
}

// One listing (the file's comment).
func mcpListenersList(ctx context.Context, call *McpCall, in *sidecar.ListenersToolArgs, result *McpResult) (*sidecar.ListenersToolResult, error) {
	if call == nil || call.Network == nil {
		return nil, errMcpListenersUnavailable
	}
	network, ok := call.Network.(mcpListenersNetwork)
	if !ok {
		return nil, errMcpListenersUnavailable
	}
	component, err := network.Listeners()
	if err != nil || component == nil {
		return nil, errMcpListenersUnavailable
	}
	result.SetSource(mcpListenersSourceName)
	result.Member()
	answer, err := component.ToolList(ctx, in, false, result.Untrusted)
	switch {
	case errors.Is(err, sidecar.ErrListenersToolArguments):
		return nil, errMcpListenersArguments
	case errors.Is(err, sidecar.ErrListenersDeviceNotFound):
		return nil, errMcpListenersNotFound
	case errors.Is(err, sidecar.ErrListenersToolTaintFirst):
		return nil, errMcpListenersTaint
	case err != nil:
		return nil, errMcpListenersUnavailable
	}
	if answer.Included {
		// whole descriptions, the run tainted first: each between MCP's markers, a planted marker broken
		for _, device := range answer.Devices {
			for _, entry := range device.Entries {
				if entry.DescriptionWriter != "" {
					entry.Description = result.Fence(entry.Description)
				}
			}
		}
	}
	return answer, nil
}
