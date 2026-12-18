// Setup composes the same login and install entry points, with the caller's instance carried by the cli.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/docopt/docopt-go"
	"github.com/urnetwork/sidecar"
)

// No installer flags or approval defaults are inherited by setup.
func init() {
	registerUrCommand(&urCommand{
		name:    "setup",
		usage:   "  ur setup [--invite=<link>]\n\nur setup is ur login, then ur install. Anything it does, those two do.",
		summary: "ur setup is ur login, then ur install. Anything it does, those two do.",
		run:     runUrSetup,
	})
}

// Query a running daemon without spawning one or probing any service hosts.
func urSetupSignedIn(ctx context.Context, cli *urCli) string {
	ctx, cancel := context.WithTimeout(ctx, cli.settings.CallTimeout)
	defer cancel()
	path, err := cli.socketPath(cli.instance)
	if err != nil {
		return ""
	}
	client, err := cli.dialDaemon(ctx, path, cli.hello(sidecar.DaemonModeControl))
	if err != nil {
		return ""
	}
	defer client.Close()
	reply := &urStatusReply{}
	if err := client.Call(ctx, urMethodStatus, &urStatusParams{}, false, reply); err != nil {
		return ""
	}
	for _, network := range reply.Networks {
		if network.NetworkId != (sidecar.Id{}) && network.SidecarId != nil {
			host, err := os.Hostname()
			if err != nil {
				host = cli.instance
			}
			return fmt.Sprintf("%s on %s", network.NetworkId, sidecar.HarnessSanitizeLine(host))
		}
	}
	return ""
}

// Preserve the failing command's exit code, including an interrupt during the checklist.
func runUrSetup(ctx context.Context, cli *urCli, options docopt.Opts) error {
	cli.printf("ur setup is ur login, then ur install.\n")
	if signedIn := urSetupSignedIn(ctx, cli); signedIn != "" {
		cli.printf("Step 1 of 2: ur login: already signed in to %s; skipped\n", signedIn)
	} else {
		cli.printf("Step 1 of 2: ur login\n")
		if err := urCommands["login"].run(ctx, cli, options); err != nil {
			return fmt.Errorf("ur login: %w, or run ur doctor", err)
		}
	}
	cli.printf("Step 2 of 2: ur install\n")
	if err := urCommands["install"].run(ctx, cli, docopt.Opts{}); err != nil {
		return fmt.Errorf("ur install: %w, or run ur doctor", err)
	}
	return nil
}
