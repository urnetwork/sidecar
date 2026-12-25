// ur agents revoke <name> (DESIGN §5.5, owner decision 285; DESIGN-COMPUTE §20.5): the person ends the registration an
// agent's name holds on this device, through the daemon's agents.revoke (the root's agents_daemon_revoke.go). The
// question on /dev/tty says what ends and what stays; without a yes, or with no terminal to ask, nothing is revoked, and
// the daemon refuses a caller under a harness whatever it answered. An agent on another device is revoked there, and a
// tagged agent of its own by ur admin agents revoke.

package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// What a no on the terminal answers.
var errUrAgentsNotRevoked = errors.New("not revoked")

// ur agents revoke <name>.
func runUrAgentsRevoke(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params := &sidecar.DaemonAgentsRevokeParams{Network: urOptionString(options, "--network"), Agent: urOptionString(options, "<name>")}
	if err := sidecar.DefaultSidecarAgentLabelSettings().Check(params.Agent); err != nil {
		return &urExitError{code: urExitUsage, err: err}
	}
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("End %s's registration on this device?\n"+
		"This device signs nothing more as %s, its card retires, and its leave to write to support without asking you ends.\n"+
		"What it wrote stays. It is not stopped if it runs now, and a session under the same name registers as a new agent.\n", params.Agent, params.Agent))
	if err != nil {
		return err
	}
	if !confirmed {
		return errUrAgentsNotRevoked
	}
	reply := &sidecar.DaemonAgentsRevokeReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodAgentsRevoke, params, true, reply); err != nil {
		return err
	}
	if urOptionBool(options, "--json") {
		encoded, err := urSearchJson(reply)
		if err != nil {
			return err
		}
		_, err = cli.stdout.Write(encoded)
		return err
	}
	cli.printf("%s\n", urSearchSafe(fmt.Sprintf("ended the registration of %s on this device", reply.Agent)))
	return nil
}
