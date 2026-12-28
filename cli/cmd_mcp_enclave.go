// ur mcp --enclave <net> (DESIGN-MCP.md §51.9; D-AG-11; CO-151): the stdio bridge to the network's MCP enclave, which
// dials it with ECH, checks its evidence against the published measurement and its certificate's key against the
// evidence, and only then carries the harness's session, end to end (sidecar/mcpbridge). --require-ech refuses an
// enclave whose address has no ECH config list yet, rather than saying on stderr that the network's name is visible
// on the path.
//
// The enclave's address, the record that its evidence is compared with and its tokens come through the daemon
// (mcp_enclave_token.go).
//
// A person who runs it in a terminal has no session to carry: it signs them in at the enclave, for the harnesses that
// start it later.

package cli

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcpbridge"
)

// The bridge's parts for a network: its enclave's address, the evidence check and the token. Tests replace them.
var urMcpEnclaveParts func(ctx context.Context, cli *urCli, network string) (mcpbridge.EnclaveResolver, mcpbridge.EvidenceVerifier, mcpbridge.TokenSource, error)

func runUrMcpEnclave(ctx context.Context, cli *urCli, network string, requireEch bool) error {
	if network == "" {
		return errors.New("ur mcp --enclave requires a network")
	}
	resolver, verifier, tokens, err := urMcpEnclaveParts(ctx, cli, network)
	if err != nil {
		return err
	}
	if cli.stdinIsTerminal() {
		if _, err := tokens.Token(ctx, ""); err != nil {
			return err
		}
		cli.printf("You are signed in at the MCP enclave of %s. A harness starts this command by itself: put it in the harness's settings as an MCP server.\n", sidecar.HarnessSanitizeLine(network))
		return nil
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
