// ur mcp --enclave <net> (DESIGN-MCP.md §51.9; D-AG-11; CO-151): the stdio bridge to the network's MCP enclave, which
// dials it with ECH, checks its evidence against the published measurement and its certificate's key against the
// evidence, and only then carries the harness's session, end to end (sidecar/mcpbridge). --require-ech refuses an
// enclave whose address has no ECH config list yet, rather than saying on stderr that the network's name is visible
// on the path.
//
// What the bridge reads of the network comes from two other parts of the agent track: the MCP enclave's address, ECH
// config list and evidence check (the enclave work, M14), and the agent key's token audience-bound to the enclave
// (the account work, M4). Each installs its part in urMcpEnclaveParts; until both have, the command answers that the
// MCP enclave isn't available yet.

package main

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar/mcpbridge"
)

// The bridge's parts for a network: its enclave's address, the evidence check and the token. Nil until the enclave
// and account work install them.
var urMcpEnclaveParts func(ctx context.Context, cli *urCli, network string) (mcpbridge.EnclaveResolver, mcpbridge.EvidenceVerifier, mcpbridge.TokenSource, error)

// What ur mcp --enclave answers before its parts are installed.
var errUrMcpEnclaveNotAvailableYet = errors.New("ur mcp --enclave: not_available_yet: the MCP enclave isn't available yet (M14)")

func runUrMcpEnclave(ctx context.Context, cli *urCli, network string, requireEch bool) error {
	if network == "" {
		return errors.New("ur mcp --enclave requires a network")
	}
	if urMcpEnclaveParts == nil {
		return errUrMcpEnclaveNotAvailableYet
	}
	resolver, verifier, tokens, err := urMcpEnclaveParts(ctx, cli, network)
	if err != nil {
		return err
	}
	bridge := &mcpbridge.Bridge{
		Network:    network,
		Resolver:   resolver,
		Verifier:   verifier,
		Tokens:     tokens,
		RequireEch: requireEch,
	}
	return bridge.Run(ctx, cli.stdin, cli.stdout, cli.stderr)
}
