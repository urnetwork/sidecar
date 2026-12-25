// Find a file by a glob or by the words used to describe it.
package cli

import (
	"context"
	"errors"
	"fmt"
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
	}{Network: urOptionString(options, "--network")}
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
	var out sidecar.FileFindResult
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodFind, &params, false, &out); err != nil {
		return err
	}
	show := func(file *sidecar.FileFindMatch) {
		name := file.Path
		if file.Kind == "folder" {
			name += "/"
		}
		if file.Why != "" {
			name += " — " + file.Why
		}
		fmt.Fprintln(cli.stdout, urSearchSafe(name))
	}
	for _, file := range out.Files {
		show(file)
	}
	if 0 < len(out.Deleted) {
		fmt.Fprintln(cli.stdout, "From deleted mail:")
		for _, file := range out.Deleted {
			show(file)
		}
		if more := out.DeletedCount - len(out.Deleted); 0 < more {
			fmt.Fprintf(cli.stderr, "%d more from deleted mail.\n", more)
		}
	}
	if out.Remaining > 0 {
		fmt.Fprintf(cli.stderr, "%d more. Narrow the search.\n", out.Remaining)
	}
	if out.Withheld > 0 {
		fmt.Fprintf(cli.stderr, "%d untrusted results withheld.\n", out.Withheld)
	}
	for _, gap := range out.Coverage {
		fmt.Fprintln(cli.stderr, urSearchSafe(gap))
	}
	return nil
}
