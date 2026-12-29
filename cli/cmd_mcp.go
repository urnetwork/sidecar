// ur mcp (§5.8, §16): relays a harness's stdio to the daemon's MCP, after §5.8's hello naming the harness and
// agent. It alone speaks MCP: bare ur on a pipe prints help (CO-257, which changes owner decision 57). The daemon's MCP server is §16's, registered as its
// mcp mode; a daemon without one refuses the hello, and the relay says so on stderr.

package cli

import (
	"context"
	"errors"
	"fmt"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

func init() {
	registerUrCommand(&urCommand{
		name: "mcp",
		usage: "  ur mcp [--agent=<name>] [--harness=<name>] [--mcp-evs-read-extension=<name>]\n" +
			"  ur mcp --enclave=<net> [--require-ech]",
		summary: "speak MCP on standard input and output, for the agent that starts it",
		run:     runUrMcp,
	})
}

// Resolve an invocation's choice before any dial, spawn or daemon setup.
// The name alone never establishes a reader agreement.
func urEvsReadOption(settings *urSettings, options docopt.Opts) (string, error) {
	name := settings.RelayEvsReadExtension
	if options["--mcp-evs-read-extension"] != nil {
		var err error
		name, err = options.String("--mcp-evs-read-extension")
		if err != nil || name == "" {
			return "", errors.New("--mcp-evs-read-extension requires a name")
		}
	}
	if name != "" {
		if _, err := mcp.NewMcpEvsReadOfferCheck(name); err != nil {
			return "", err
		}
	}
	return name, nil
}

func runUrMcp(ctx context.Context, cli *urCli, options docopt.Opts) error {
	if cli.stdinIsTerminal() {
		fmt.Fprintln(cli.stderr, "ur mcp speaks MCP with an agent that starts it: ur install sets that up, and Ctrl-C ends this")
	}
	if options["--enclave"] != nil {
		// the stdio bridge to the network's MCP enclave (cmd_mcp_enclave.go)
		network, _ := options.String("--enclave")
		requireEch, _ := options.Bool("--require-ech")
		return runUrMcpEnclave(ctx, cli, network, requireEch)
	}
	name, err := urEvsReadOption(cli.settings, options)
	if err != nil {
		return err
	}
	hello := cli.hello(sidecar.DaemonModeMcp)
	hello.Agent, _ = options.String("--agent")
	hello.Harness, _ = options.String("--harness")
	return relayToDaemon(ctx, cli, hello, name)
}
