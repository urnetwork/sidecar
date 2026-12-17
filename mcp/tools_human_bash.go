//go:build !js && !ios && !android && !sdk_mobile_bind

// enclave_exec (§37.16). The network's verified enclave runner owns the
// policy and approval for the command. MCP can neither draw a dialog nor
// collect its response. The session is tainted before running a command.
package mcp

import (
	"context"

	"github.com/urnetwork/sidecar"
)

// The same enclave-only boundary as ur bash. No agent-controlled run id.
type mcpHumanBashNetwork interface {
	HumanBash(context.Context, *sidecar.HumanBashParams, sidecar.Id, sidecar.Id) (*sidecar.HumanBashResult, error)
}

// One command in the selected or default enclave.
type mcpHumanBashIn struct {
	Enclave string `json:"enclave,omitempty" jsonschema:"the name of your enclave, or omit for the agents' enclave"`
	Command string `json:"command" jsonschema:"a command, using human-only stand-ins for private values"`
}

// Refusals are constant text. Both output channels are untrusted.
func init() {
	registerMcpTools(func(catalog *McpCatalog, server *McpServer) {
		AddTool(catalog, &McpToolSpec[mcpHumanBashIn]{
			Name:        "enclave_exec",
			Tier:        McpTierWrite,
			MayAct:      true,
			Description: "Run one command in your verified enclave. Use ⟦ask:password:Label⟧ as a file descriptor path. Never ask for private values in chat.",
			Access:      func(*McpCall, *mcpHumanBashIn) ([]McpAccess, error) { return nil, nil },
		}, func(ctx context.Context, call *McpCall, in *mcpHumanBashIn, result *McpResult) (*sidecar.HumanBashResult, error) {
			network, ok := call.Network.(mcpHumanBashNetwork)
			if !ok || call.RunId == (sidecar.Id{}) {
				return nil, NewMcpError(McpCodeUnavailable, sidecar.ErrHumanInputEnclave.Error(), false)
			}
			if err := result.Untrusted(ctx); err != nil {
				return nil, err
			}
			agentId := sidecar.Id{}
			if agent := mcpCallAgentId(call); agent != nil {
				agentId = *agent
			}
			out, err := network.HumanBash(ctx, &sidecar.HumanBashParams{Enclave: in.Enclave, Command: in.Command}, call.RunId, agentId)
			if err != nil || out == nil {
				return nil, NewMcpError(McpCodeUnavailable, "the enclave call was declined or is unavailable", false)
			}
			out.Stdout = result.Fence(out.Stdout)
			out.Stderr = result.Fence(out.Stderr)
			return out, nil
		})
	})
}
