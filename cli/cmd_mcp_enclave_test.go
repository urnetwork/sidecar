// ur mcp --enclave <net> (DESIGN-MCP.md §51.9): parsed apart from the daemon relay, it runs the bridge on ur's stdio with
// its parts, --require-ech reaching it.

package cli

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/mcpbridge"
)

type testEnclaveResolver struct{ network string }

func (self *testEnclaveResolver) ResolveEnclave(ctx context.Context, network string) (*mcpbridge.EnclaveEndpoint, error) {
	self.network = network
	return &mcpbridge.EnclaveEndpoint{Url: "https://mcp.testnet.ur.network/mcp"}, nil
}

func TestUrMcpEnclave(t *testing.T) {
	cli, _, stderr := newTestUrCli(filepath.Join(shortTestDirectory(t), "none"))
	saved := urMcpEnclaveParts
	defer func() { urMcpEnclaveParts = saved }()
	resolver := &testEnclaveResolver{}
	urMcpEnclaveParts = func(ctx context.Context, cli *urCli, network string) (mcpbridge.EnclaveResolver, mcpbridge.EvidenceVerifier, mcpbridge.TokenSource, error) {
		return resolver, nil, nil, nil
	}
	// the endpoint has no ECH config list, and --require-ech refuses it before any dial
	if code := cli.main(context.Background(), []string{"ur", "mcp", "--enclave=testnet", "--require-ech"}); code == urExitOk ||
		resolver.network != "testnet" || !strings.Contains(stderr.String(), mcpbridge.ErrNoEch.Error()) {
		t.Fatalf("exit %d, network %q, said %q", code, resolver.network, stderr)
	}
}

type testEnclaveTokens struct {
	asked int
	err   error
}

func (self *testEnclaveTokens) Token(ctx context.Context, resource string) (string, error) {
	self.asked += 1
	return "synthetic", self.err
}

// A person who runs it in a terminal signs in, and no session is carried.
func TestUrMcpEnclaveSignsAPersonInAtATerminal(t *testing.T) {
	saved := urMcpEnclaveParts
	defer func() { urMcpEnclaveParts = saved }()
	for _, refused := range []error{nil, errUrMcpEnclaveLate} {
		cli, stdout, stderr := newTestUrCli(filepath.Join(shortTestDirectory(t), "none"))
		cli.stdinIsTerminal = func() bool { return true }
		tokens, resolver := &testEnclaveTokens{err: refused}, &testEnclaveResolver{}
		urMcpEnclaveParts = func(ctx context.Context, cli *urCli, network string) (mcpbridge.EnclaveResolver, mcpbridge.EvidenceVerifier, mcpbridge.TokenSource, error) {
			return resolver, nil, tokens, nil
		}
		code := cli.main(context.Background(), []string{"ur", "mcp", "--enclave=testnet"})
		signedIn := strings.Contains(stdout.String(), "You are signed in at the MCP enclave of testnet")
		if tokens.asked != 1 || resolver.network != "" || signedIn != (refused == nil) || (code == urExitOk) != (refused == nil) ||
			strings.Contains(stdout.String()+stderr.String(), "synthetic") {
			t.Errorf("%v: exit %d, asked %d times, %q %q", refused, code, tokens.asked, stdout, stderr)
		}
	}
}
