// ur mcp --enclave <net> (DESIGN-MCP.md §51.9): parsed apart from the daemon relay, it dials no daemon; before the
// enclave and account work install its parts it answers not_available_yet; with them, it runs the bridge on ur's
// stdio, --require-ech reaching it.

package main

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcpbridge"
)

type testEnclaveResolver struct{ network string }

func (self *testEnclaveResolver) ResolveEnclave(ctx context.Context, network string) (*mcpbridge.EnclaveEndpoint, error) {
	self.network = network
	return &mcpbridge.EnclaveEndpoint{Url: "https://mcp.testnet.ur.network/mcp"}, nil
}

func TestUrMcpEnclave(t *testing.T) {
	cli, _, stderr := newTestUrCli(filepath.Join(shortTestDirectory(t), "none"))
	cli.dialDaemon = func(ctx context.Context, socketPath string, hello *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
		t.Error("ur mcp --enclave dialed the daemon")
		return nil, errors.New("not here")
	}
	if code := cli.main(context.Background(), []string{"ur", "mcp", "--enclave=testnet"}); code == urExitOk ||
		!strings.Contains(stderr.String(), "not_available_yet") {
		t.Fatalf("exit %d, said %q", code, stderr)
	}

	saved := urMcpEnclaveParts
	defer func() { urMcpEnclaveParts = saved }()
	resolver := &testEnclaveResolver{}
	urMcpEnclaveParts = func(ctx context.Context, cli *urCli, network string) (mcpbridge.EnclaveResolver, mcpbridge.EvidenceVerifier, mcpbridge.TokenSource, error) {
		return resolver, nil, nil, nil
	}
	stderr.Reset()
	// the endpoint has no ECH config list, and --require-ech refuses it before any dial
	if code := cli.main(context.Background(), []string{"ur", "mcp", "--enclave=testnet", "--require-ech"}); code == urExitOk ||
		resolver.network != "testnet" || !strings.Contains(stderr.String(), mcpbridge.ErrNoEch.Error()) {
		t.Fatalf("exit %d, network %q, said %q", code, resolver.network, stderr)
	}
}
