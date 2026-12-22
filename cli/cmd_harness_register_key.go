// Registration is a distinct opt-in. Starting the daemon, listing peers
// or asking for an attachment can never consent to a new SSH key.
package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/docopt/docopt-go"
	"github.com/urnetwork/sidecar"
)

// This action requires an interactive terminal on the person's control.
func init() {
	registerUrHarnessSubcommand(&urHarnessSubcommand{name: "register-key", usage: "  ur harness register-key [--network=<net>]", run: runUrHarnessRegisterKey})
}

// Hold the authenticated connection through review and consumption.
func runUrHarnessRegisterKey(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network, _ := options.String("--network")
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	dial, cancel := context.WithTimeout(ctx, cli.settings.CallTimeout)
	client, err := cli.connectDaemon(dial, cli.hello(sidecar.DaemonModeControl), nil)
	cancel()
	if err != nil {
		return err
	}
	defer client.Close()
	remote := &urHarnessAttach{view: &urHarnessView{cli: cli, person: true, network: network}, client: client}
	return remote.registerKey(ctx, tty)
}

// Show exactly the identity and purpose bound to the opaque reference.
// A lost reply or an interrupted confirmation cannot be retried here.
func (self *urHarnessAttach) registerKey(ctx context.Context, tty urTty) error {
	reply, err := self.request(ctx, "register_key_preview", nil)
	if err != nil {
		return err
	}
	key := reply.Key
	if key == nil || key.Purpose != "ssh" || key.Network == "" || key.Device == "" || key.Reference == "" || !strings.HasPrefix(key.Fingerprint, "SHA256:") {
		return sidecar.ErrHarnessRpcRefused
	}
	if _, err := fmt.Fprintf(tty, "Register this device’s SSH key for remote Harness connections?\nNetwork %+q\nDevice %+q\nFingerprint %+q\nThis does not grant access to other devices. [y/N] ", key.Network, key.Device, key.Fingerprint); err != nil {
		return err
	}
	answer, err := tty.readLine()
	if err != nil {
		return err
	}
	if !strings.EqualFold(answer, "yes") && !strings.EqualFold(answer, "y") {
		return sidecar.ErrHarnessRpcRefused
	}
	if _, err := self.request(ctx, "register_key", &sidecar.HarnessRemoteKeyConfirmation{Reference: key.Reference, Confirmed: true}); err != nil {
		return err
	}
	_, err = fmt.Fprintln(tty, "This SSH key is registered.")
	return err
}
