// Pass through the argument vector exactly, including repeated options,
// -- and operands that happen to start with punctuation.
package cli

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/urnetwork/sidecar"
)

// Register the command and its daemon operation together.
func init() {
	registerUrCommand(&urCommand{
		name: "rg", usage: "  ur rg [--network=<net>] <rg-argument>...", summary: "search text in readable ur:// files",
		raw: func(ctx context.Context, cli *urCli, args []string) int { return runUrRg(ctx, cli, args, false) },
	})
	registerUrCommand(&urCommand{
		name: "grep", usage: "  ur grep [--network=<net>] <grep-argument>...", summary: "the same search with GNU grep's options, patterns and output",
		raw: func(ctx context.Context, cli *urCli, args []string) int { return runUrRg(ctx, cli, args, true) },
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, func(target urDaemonTarget) []*sidecar.DaemonMethod {
		network, ok := target.(*urDaemonNetwork)
		if !ok || network.daemon == nil {
			return nil
		}
		return []*sidecar.DaemonMethod{sidecar.DaemonRgMethod()}
	})
}

// The daemon owns the selected network and resolves trusted process
// ancestry before disclosing untrusted output. grep reads the words as GNU
// grep's: rg gives -r and -E other meanings, and would search without an error.
func runUrRg(ctx context.Context, cli *urCli, args []string, grep bool) int {
	params := struct {
		sidecar.RgArgs
		Network string `json:"network,omitempty"`
		Near    bool   `json:"near,omitempty"`
	}{}
	if len(args) > 0 && strings.HasPrefix(args[0], "--network=") {
		params.Network = strings.TrimPrefix(args[0], "--network=")
		args = args[1:]
	}
	params.Args = args
	params.Grep = grep
	// what is near a search in vain is for a person's eyes, and nothing in a pipe
	params.Near = cli.stdoutIsTerminal != nil && cli.stdoutIsTerminal()
	params.RgArgs.Near = params.Near
	result, err := sidecar.RgLocal(ctx, &params.RgArgs, func(ctx context.Context, params *sidecar.DaemonRgSparseParams, result *sidecar.DaemonRgSparseResult) error {
		return cli.callDaemon(ctx, sidecar.DaemonMethodRgSparse, params, false, result)
	})
	if err == nil && result == nil {
		result = &sidecar.RgResult{}
		err = cli.callDaemon(ctx, sidecar.DaemonMethodRg, &params, false, result)
	}
	if err != nil {
		fmt.Fprintln(cli.stderr, urTerminalText(urPlainReason(err.Error())))
		return 2
	}
	print := func(out io.Writer, printed string, terminal bool) {
		if !terminal {
			fmt.Fprint(out, printed)
			return
		}
		for line := range strings.SplitAfterSeq(printed, "\n") {
			text, newline := strings.CutSuffix(line, "\n")
			fmt.Fprint(out, urSearchSafe(text))
			if newline {
				fmt.Fprintln(out)
			}
		}
	}
	print(cli.stdout, result.Text, cli.stdoutIsTerminal != nil && cli.stdoutIsTerminal())
	// names in a diagnostic are a repo's own bytes, and stderr is a terminal more often than not
	print(cli.stderr, result.Errors, true)
	return result.ExitCode
}
