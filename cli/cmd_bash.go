// ur bash (§37.16) forwards a single command to an attested enclave.
// The invoking terminal can neither answer a prompt nor supply a value.
package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The method is intentionally separate from a terminal shell. The daemon
// serves it (sidecar.Daemon.HumanBashMethod) and binds it to its caller.
const urBashMethod = sidecar.HumanBashMethod

// Registers the same caller and daemon path on every desktop.
func init() {
	registerUrCommand(&urCommand{
		name:    "bash",
		usage:   "  ur bash [--enclave=<name>] [--] <command> [--network=<net>]",
		summary: "run a command in your enclave with human-only input",
		run:     runUrBash,
	})
}

// Asks the person on their controlling terminal, never on stdin, before
// a command that will show them no dialog of ur's own.
func confirmUrBash(cli *urCli, params *sidecar.HumanBashParams) error {
	tty, err := cli.openTty()
	if err != nil {
		return err
	}
	defer tty.Close()
	place := "your enclave"
	if params.Enclave != "" {
		place = "enclave " + urCommandText(params.Enclave)
	}
	if _, err := fmt.Fprintf(tty, "Run in %s, where your agents work:\n%s\nConfirm this one command [y/N] ", place, urCommandText(params.Command)); err != nil {
		return err
	}
	answer, err := tty.readLine()
	if err != nil {
		return err
	}
	if !strings.EqualFold(answer, "y") && !strings.EqualFold(answer, "yes") {
		return errors.New("declined")
	}
	return nil
}

// Prints only the redacted result supplied by the enclave call.
func runUrBash(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params := &sidecar.HumanBashParams{Network: urOptionString(options, "--network"), Enclave: urOptionString(options, "--enclave"), Command: urOptionString(options, "<command>")}
	reply := &sidecar.DaemonHumanBashReply{}
	if err := cli.awaitDaemon(ctx, urBashMethod, params, false, reply); err != nil {
		return err
	}
	if reply.NeedsTerminal {
		if err := confirmUrBash(cli, params); err != nil {
			return err
		}
		reply = &sidecar.DaemonHumanBashReply{}
		if err := cli.awaitDaemon(ctx, urBashMethod, params, true, reply); err != nil {
			return err
		}
		if reply.NeedsTerminal {
			return sidecar.ErrHumanInputEnclave
		}
	}
	if err := urWriteCommandOutput(cli.stdout, reply.Stdout); err != nil {
		return err
	}
	if err := urWriteCommandOutput(cli.stderr, reply.Stderr); err != nil {
		return err
	}
	if reply.Truncated {
		if err := urWriteCommandOutput(cli.stderr, "\nCommand output was truncated.\n"); err != nil {
			return err
		}
	}
	if reply.TimedOut {
		return errors.New("the enclave stopped the command at its time limit")
	}
	if reply.ExitCode != 0 {
		code := reply.ExitCode
		if code < 1 || code > 255 {
			code = urExitFailed
		}
		return &urExitError{code: code, err: fmt.Errorf("enclave command exited with status %d", reply.ExitCode)}
	}
	return nil
}
