// ur logout (§5.6, CORE-M2-07): signs this device's SidecarRevoke{removed} for one network and posts it, removes its
// client and wipes that network's state, in that order, leaving the instance's other networks running (CORE-M6-01).
// The network is --network, else the project's .ur, else the only one (§5.8). While the sign-out cannot land, as when
// api is out of reach, nothing is removed or wiped, and the next ur logout posts the same signed bytes.
//
// Before it asks, it says what the sign-out loses for good: what is stored with URnetwork, where no other device of the
// person holds the keys, and the network's storage, where this device holds its only copy (owner decisions 1167 and
// 1171). The daemon takes the call as the person's own yes, which a process below an agent's harness can't give.

package main

import (
	"context"
	"fmt"
	"slices"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

func init() {
	registerUrCommand(&urCommand{
		name:    "logout",
		usage:   "  ur logout [--network=<name>]",
		summary: "sign this device out of a network, remove its client and wipe its network state",
		run:     runUrLogout,
	})
}

func runUrLogout(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network, _ := options.String("--network")
	for _, loss := range urLogoutLosses(ctx, cli, network) {
		cli.printf("%s\n", loss)
	}
	confirmed, err := confirmOnTty(cli, "sign this device out, remove its client and delete its keys for the network?")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	if err := cli.callDaemon(ctx, urMethodLogout, &urNetworkParams{Network: network}, true, nil); err != nil {
		return err
	}
	cli.printf("logged out\n")
	return nil
}

// What signing this device out of network loses for good, a sentence each. What can't be read is said as what may be
// lost: a sign-out goes on without it, since a device that api ended answers neither call.
func urLogoutLosses(ctx context.Context, cli *urCli, network string) []string {
	losses := []string{}
	devices := &sidecar.DaemonDevicesListReply{}
	err := cli.callDaemon(ctx, sidecar.DaemonMethodDevicesList, &sidecar.DaemonDevicesListParams{Network: network}, false, devices)
	const lost = "your mail, saved logins, sessions and files in this network are lost for good, unless you have a recovery code"
	switch {
	case err != nil:
		losses = append(losses, "If this is your only device in the network, "+lost+".")
	case !slices.ContainsFunc(devices.Devices, func(device *sidecar.DaemonDevice) bool {
		// a browser's and an ephemeral machine's keys end with them
		return !device.This && !device.Ephemeral && !device.ReadOnly && device.State == sidecar.MemberDeviceLive
	}):
		losses = append(losses, "This is your only device in the network. Its keys are the only ones: without them "+lost+".")
	}
	held, byteCount, err := heldStoreOf(ctx, cli, network)
	switch {
	case err != nil:
		losses = append(losses, "If this device holds the network's storage, that goes with it.")
	case held != "":
		losses = append(losses, fmt.Sprintf("This device holds %s, %s, with no other copy, and signing out deletes it. To keep it, first run: ur storage export <dir>",
			held, urStorageSizeText(byteCount)))
	}
	return losses
}
