// ur bash (§37.16) forwards a single command to an attested enclave.
// The invoking terminal can neither answer a prompt nor supply a value.
package main

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The method is intentionally separate from a terminal shell.
const urBashMethod = sidecar.HumanBashMethod

// Registers the same caller and daemon path on every desktop.
func init() {
	registerUrCommand(&urCommand{
		name:    "bash",
		usage:   "  ur bash [--enclave=<name>] [--] <command> [--network=<net>]",
		summary: "run a command in your enclave with human-only input",
		run:     runUrBash,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urBashMethods)
}

// The host obtains the network from the daemon binding. The client
// cannot supply a run identity, prompt response or device proof.
func urBashMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	return []*sidecar.DaemonMethod{{
		Name:    urBashMethod,
		Network: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			if call.Hello == nil || call.Hello.Mode != sidecar.DaemonModeControl || call.Hello.PeerPid <= 0 || call.Sidecar == nil {
				return nil, sidecar.ErrHumanInputEnclave
			}
			var params sidecar.HumanBashParams
			if err := json.Unmarshal(call.Params, &params); err != nil {
				return nil, sidecar.ErrHumanInputField
			}
			return call.Sidecar.HumanBash(ctx, &params, sidecar.Id{}, sidecar.Id{})
		},
	}}
}

// Prints only the redacted result supplied by the enclave call.
func runUrBash(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params := &sidecar.HumanBashParams{Network: urOptionString(options, "--network"), Enclave: urOptionString(options, "--enclave"), Command: urOptionString(options, "<command>")}
	result := &sidecar.HumanBashResult{}
	if err := cli.callDaemon(ctx, urBashMethod, params, false, result); err != nil {
		return err
	}
	cli.printf("%s", result.Stdout)
	fmt.Fprint(cli.stderr, result.Stderr)
	if result.ExitCode != 0 {
		return fmt.Errorf("enclave command exited with status %d", result.ExitCode)
	}
	return nil
}
