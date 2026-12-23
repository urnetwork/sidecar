// Pass through the argument vector exactly, including repeated options,
// -- and operands that happen to start with punctuation.
package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/urnetwork/sidecar"
)

// Register the command and its daemon operation together.
func init() {
	registerUrCommand(&urCommand{name: "rg", usage: "  ur rg [--network=<net>] <rg-argument>...", summary: "search text in readable ur:// files", raw: runUrRg})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, func(target urDaemonTarget) []*sidecar.DaemonMethod {
		network, ok := target.(*urDaemonNetwork)
		if !ok || network.daemon == nil {
			return nil
		}
		return []*sidecar.DaemonMethod{sidecar.DaemonRgMethod()}
	})
}

// The daemon owns the selected network and resolves trusted process
// ancestry before disclosing untrusted output.
func runUrRg(ctx context.Context, cli *urCli, args []string) int {
	params := struct {
		sidecar.RgArgs
		Network string `json:"network,omitempty"`
	}{}
	if len(args) > 0 && strings.HasPrefix(args[0], "--network=") {
		params.Network = strings.TrimPrefix(args[0], "--network=")
		args = args[1:]
	}
	params.Args = args
	result, err := sidecar.RgLocal(ctx, &params.RgArgs, func(ctx context.Context, params *sidecar.DaemonRgSparseParams, result *sidecar.DaemonRgSparseResult) error {
		return cli.callDaemon(ctx, sidecar.DaemonMethodRgSparse, params, false, result)
	})
	if err == nil && result == nil {
		result = &sidecar.RgResult{}
		err = cli.callDaemon(ctx, sidecar.DaemonMethodRg, &params, false, result)
	}
	if err != nil {
		fmt.Fprintln(cli.stderr, err)
		return 2
	}
	if cli.stdoutIsTerminal != nil && cli.stdoutIsTerminal() {
		for line := range strings.SplitAfterSeq(result.Text, "\n") {
			text, newline := strings.CutSuffix(line, "\n")
			fmt.Fprint(cli.stdout, urSearchSafe(text))
			if newline {
				fmt.Fprintln(cli.stdout)
			}
		}
	} else {
		fmt.Fprint(cli.stdout, result.Text)
	}
	return result.ExitCode
}
