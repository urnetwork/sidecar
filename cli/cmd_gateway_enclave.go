// The agents' CLI reaches only the daemon-owned socket in the image.
// Preview and proof name the daemon's own network and loopback ports.
// No key, credential file, grant id or desktop prompt is needed.
package cli

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// Set only in the measured image, before constructing a CLI.
var urContainerSocketPath string

// Implemented by the measured CLI's single private daemon connection.
type urContainerCall func(ctx context.Context, method string, params any, confirmed bool, result any, spawnArgs ...string) error

// A preview is a read-only request. In particular, proving a listener
// never makes a grant, even if an earlier install was removed.
func urContainerGatewayGrant(ctx context.Context, call urContainerCall, request *sidecar.EnclaveContainerGrantRequest) (*sidecar.EnclaveContainerGrant, error) {
	if call == nil || request == nil || request.Harness == "" {
		return nil, sidecar.ErrEnclaveContainerNoGrant
	}
	grant := &sidecar.EnclaveContainerGrant{}
	if err := call(ctx, sidecar.EnclaveContainerGatewayGrantMethod, request, false, grant); err != nil {
		return nil, err
	}
	if !grant.Container || grant.Port <= 0 || grant.Port > 65535 || grant.NetworkId == (sidecar.Id{}) ||
		grant.Harness != request.Harness || grant.Agent != grant.Harness ||
		request.Agent != "" && request.Agent != grant.Agent || request.Network != "" && !sidecar.ToolIdNames(request.Network, grant.NetworkId) {
		return nil, sidecar.ErrEnclaveContainerNoGrant
	}
	return grant, nil
}

// The daemon already applies the sponsor's tier, tool and model gates.
// Render only those entries, using the same writer as the host harness.
func urContainerGatewayInstall(ctx context.Context, call urContainerCall, args *mcp.HarnessInstallArgs, network string, makeDefault, dryRun bool) (*mcp.HarnessGateway, *urGatewayInstall, error) {
	if args == nil || args.CloudKeyFile != "" || args.ProjectDirectory != "" {
		return nil, nil, sidecar.ErrEnclaveContainerNoGrant
	}
	grant, err := urContainerGatewayGrant(ctx, call, &sidecar.EnclaveContainerGrantRequest{Harness: args.Harness, Agent: args.Agent, Network: network, Preview: dryRun})
	if err != nil {
		return nil, nil, err
	}
	// The label the install was asked for, as the host's own install writes it: Claude Code's settings refuse another
	// one, and none means the grant's, which urContainerGatewayGrant checked is the harness's name.
	gateway := &mcp.HarnessGateway{
		NetworkId: grant.NetworkId, Port: grant.Port, Agent: args.Agent, Tiers: grant.Tiers, Default: makeDefault,
		StreamIdleTimeoutMillis: sidecar.DefaultGatewaySettings().HarnessStreamIdleTimeout.Milliseconds(),
	}
	for _, model := range grant.Models {
		if model == nil || !model.Tools || model.Name == "" {
			return nil, nil, sidecar.ErrEnclaveContainerNoGrant
		}
		gateway.Models = append(gateway.Models, &mcp.HarnessGatewayModel{
			Name: model.Name, ContextWindow: model.ContextWindow, MaxOutput: model.MaxOutput,
			Tools: model.Tools, Images: model.Images, Effort: model.Effort,
		})
	}
	return gateway, &urGatewayInstall{network: grant.NetworkId.String()}, nil
}

// Compare the actual listener answers before the token request, never
// using the desktop gateway.key method in the container.
func urContainerGatewayToken(ctx context.Context, call urContainerCall, out io.Writer, params *sidecar.GatewayTokenParams) error {
	grant, err := urContainerGatewayGrant(ctx, call, &sidecar.EnclaveContainerGrantRequest{Harness: params.Harness, Agent: params.Agent, Network: params.Network, Preview: true, Existing: true})
	if err != nil {
		return err
	}
	if err := sidecar.ProveContainerGateway(ctx, sidecar.DefaultGatewaySettings(), grant); err != nil {
		return err
	}
	token := &sidecar.EnclaveContainerToken{}
	request := &sidecar.EnclaveContainerTokenRequest{Harness: grant.Harness, Agent: grant.Agent}
	if err := call(ctx, sidecar.EnclaveContainerGatewayTokenMethod, request, false, token); err != nil {
		return err
	}
	if !strings.HasPrefix(token.Token, sidecar.GatewayTokenPrefix) || token.ExpiresMillis <= 0 {
		return sidecar.ErrEnclaveContainerNoGrant
	}
	_, err = fmt.Fprintln(out, token.Token)
	return err
}
