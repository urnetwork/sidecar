//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// enclave_exec (§37.16). The network's verified enclave runner owns the
// policy and approval for the command. MCP can neither draw a dialog nor
// collect its response. The session is tainted before running a command.
package mcp

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar"
)

// The same enclave-only boundary as ur bash. No agent-controlled run id.
type mcpHumanBashNetwork interface {
	HumanBash(context.Context, *sidecar.HumanBashParams, sidecar.Id, sidecar.Id) (*sidecar.HumanBashResult, error)
}

// Taint before sending to the isolated host. The host verifies the
// incarnation, authorizes the marked command and masks output before
// either stream can return. No failure retries on the SSH path.
func mcpHumanBash(ctx context.Context, call *McpCall, in *mcpEnclaveCommand, result *McpResult) (*mcpEnclaveCommandResult, error) {
	if call == nil || call.Session == nil || call.Session.server == nil || call.Session.server.binder == nil || result == nil {
		return nil, errMcpNoCall
	}
	network, ok := call.Network.(mcpHumanBashNetwork)
	if !ok || call.RunId == (sidecar.Id{}) {
		return nil, NewMcpError(McpCodeUnavailable, sidecar.ErrHumanInputEnclave.Error(), false)
	}
	agent := sidecar.Id{}
	if id := mcpCallAgentId(call); id != nil {
		agent = *id
	}
	live := mcpEnclaveCaller(call, agent)
	declined := NewMcpError(McpCodeUnavailable, "the enclave call was declined or is unavailable", false)
	if !live(ctx) {
		return nil, declined
	}
	if err := result.Untrusted(ctx); err != nil {
		return nil, err
	}
	if !live(ctx) {
		return nil, declined
	}
	out, err := network.HumanBash(ctx, &sidecar.HumanBashParams{Enclave: in.Enclave, Command: in.Command}, call.RunId, agent)
	if errors.Is(err, sidecar.ErrHumanBashLost) || err == nil && out != nil && !live(ctx) {
		// it may have done its work, so the agent must not read this as a command that never ran
		return nil, NewMcpError(McpCodeUnavailable, sidecar.ErrHumanBashLost.Error(), false)
	}
	if err != nil || out == nil {
		return nil, declined
	}
	reply := &mcpEnclaveCommandResult{
		Stdout: result.Fence(out.Stdout), Stderr: result.Fence(out.Stderr), ExitCode: int64(out.ExitCode), TimedOut: out.TimedOut,
	}
	if out.Truncated || out.TimedOut {
		reply.Truncated = &out.Truncated
	}
	return reply, nil
}
