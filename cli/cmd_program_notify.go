// ur program notify (DESIGN-UI Q-UI-99, T14's "Tell me when it finishes"): the person's act that turns a program's
// finish notices on for this device, or with --off off, through the daemon's program.notify; --status reads the
// switch alone. A notice says only which program finished and why (a goal done, or a run stopped or failed); the
// device that shows it writes the words: the app, or ur itself (program_finish_lines.go). The registration also adds the
// daemon's program.notify and program.finishes.

package cli

import (
	"context"
	"fmt"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// Registers ur program notify and the daemon's finish-notice methods.
func init() {
	registerUrProgramSubcommand(&urProgramSubcommand{
		words: []string{"notify"},
		usage: "  ur program notify <program> [--off | --status] [--network=<net>]",
		run:   runUrProgramNotify,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urProgramFinishMethods)
}

// Registers the finish-notice methods on the daemon that hosts the selected member's Sidecar.
func urProgramFinishMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	network, ok := target.(*urDaemonNetwork)
	if !ok {
		return nil
	}
	return sidecar.ProgramFinishDaemonMethods(network.daemon)
}

// ur program notify: the switch read, or the person's act that turns it.
func runUrProgramNotify(ctx context.Context, cli *urCli, options docopt.Opts) error {
	id, err := urProgramId(options)
	if err != nil {
		return err
	}
	params := &sidecar.DaemonProgramNotifyParams{Network: urOptionString(options, "--network"), Program: id.String()}
	reply := &sidecar.DaemonProgramNotifyReply{}
	if urOptionBool(options, "--status") {
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodProgramNotify, params, false, reply); err != nil {
			return err
		}
	} else {
		notify := !urOptionBool(options, "--off")
		params.Notify = &notify
		question := fmt.Sprintf("Tell you when program %s finishes?", id)
		if !notify {
			question = fmt.Sprintf("Stop telling you when program %s finishes?", id)
		}
		done, err := callUrProgramPersonAct(ctx, cli, sidecar.DaemonMethodProgramNotify, params, question, reply)
		if err != nil {
			return err
		}
		if !done {
			cli.printf("Nothing changed.\n")
			return nil
		}
	}
	if reply.Notify {
		cli.printf("You'll be told when program %s finishes on this device: by the URnetwork app where it runs, else under your next ur command and in ur status.\n", id)
	} else {
		cli.printf("You won't be told when program %s finishes on this device.\n", id)
	}
	return nil
}
