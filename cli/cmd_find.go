// Find a file by a glob or by the words used to describe it.
package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/docopt/docopt-go"
	"github.com/urnetwork/sidecar"
)

// Register the terminal command and its network method together.
func init() {
	registerUrCommand(&urCommand{name: "find", summary: "find readable files by name or description", usage: "  ur find <words>... [--pattern=<glob>] [--path=<path>] [--everywhere] [--sort=<sort>] [--limit=<n>] [--untrusted=<choice>] [--network=<network>]", run: runUrFind})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, func(target urDaemonTarget) []*sidecar.DaemonMethod {
		devices, ok := target.(urDevicesTarget)
		if !ok || devices.devicesDaemon() == nil {
			return nil
		}
		return []*sidecar.DaemonMethod{sidecar.DaemonFileFindMethod()}
	})
}

// Explicit --pattern narrows a description. A lone glob keeps path-only output.
func runUrFind(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params := struct {
		sidecar.FileFindArgs
		Network string `json:"network,omitempty"`
		From    string `json:"from,omitempty"`
		// a repo's files as every tool names them
		Places bool `json:"places,omitempty"`
		// what is near a search in vain is for a person's eyes, and nothing in a pipe
		Near bool `json:"near,omitempty"`
	}{Network: urOptionString(options, "--network"), Places: true, Near: cli.stdoutIsTerminal != nil && cli.stdoutIsTerminal()}
	params.Query = strings.Join(urOptionStrings(options, "<words>"), " ")
	params.Pattern = urOptionString(options, "--pattern")
	if params.Pattern == "" && strings.ContainsAny(params.Query, "*?[") {
		params.Pattern, params.Query = params.Query, ""
	}
	params.Path = urOptionString(options, "--path")
	params.Everywhere = urOptionBool(options, "--everywhere")
	params.Untrusted = urOptionString(options, "--untrusted")
	params.Sort = urOptionString(options, "--sort")
	if n := urOptionString(options, "--limit"); n != "" {
		limit, err := strconv.Atoi(n)
		if err != nil || limit < 1 {
			return errors.New("--limit needs a positive count")
		}
		params.Limit = limit
	}
	// The folder the person is in is the one they most likely mean.
	if folder, err := os.Getwd(); err == nil {
		if folder, err = filepath.EvalSymlinks(folder); err == nil {
			params.From = filepath.ToSlash(folder)
		}
	}
	var out sidecar.FileFindResult
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodFind, &params, false, &out); err != nil {
		return err
	}
	for _, line := range out.Lines() {
		fmt.Fprintln(cli.stdout, urSearchSafe(line))
	}
	if 0 < len(out.Deleted) {
		fmt.Fprintln(cli.stdout, "From deleted mail:")
		for _, line := range (&sidecar.FileFindResult{Files: out.Deleted}).Lines() {
			fmt.Fprintln(cli.stdout, urSearchSafe(line))
		}
		if more := out.DeletedCount - len(out.Deleted); 0 < more {
			fmt.Fprintf(cli.stderr, "%d more from deleted mail.\n", more)
		}
	}
	if out.Remaining > 0 {
		fmt.Fprintf(cli.stderr, "%d more. Narrow the search.\n", out.Remaining)
	}
	if withheld := out.WithheldLine(); withheld != "" {
		fmt.Fprintln(cli.stderr, withheld)
	}
	for _, gap := range out.Coverage {
		fmt.Fprintln(cli.stderr, urSearchSafe(gap))
	}
	for line := range strings.Lines(out.Near) {
		fmt.Fprintln(cli.stderr, urSearchSafe(strings.TrimSuffix(line, "\n")))
	}
	return nil
}
