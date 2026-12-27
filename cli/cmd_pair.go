// ur pair (§5.8's storage.pairings, storage.pair and storage.unpair; §7.9's pair and unpair rows; D-CORE-27; owner
// decision 816's answer 19; FS-148's CLI case): two Community devices that each hold an island pair for reach alone.
//
//	ur pair ls            this island's pairings and the devices it may pair with (storage.pairings, plain)
//	ur pair add           opens pairing on this device and lists the candidates and the offers it has: asked y/N on
//	                      /dev/tty, then sent confirmed (storage.pair, a Confirm method)
//	ur pair add <device>  offers <device> a pairing, or accepts the one it offered, prints the pairing number in
//	                      twelve groups and asks on /dev/tty whether the other device shows the same: yes signs this
//	                      island's admission of it for reach alone, held until the other device confirms too; no
//	                      cancels the pairing on both
//	ur pair rm <device>   unpairs: this island revokes the device and hands it the revocation, so its island revokes
//	                      this one in turn (storage.unpair, a Confirm method)
//
// A device is named by its sidecar id, a prefix of it that names one device listed, or its device name. Nothing is
// sent without the person's yes on a terminal: a pairing admits a device on a comparison only the person can make.
// This file's names say island pairing: `Pair` and `pair` alone are the app and daemon pairing's (CORE-M8-02).

package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

func init() {
	registerUrCommand(&urCommand{
		name: "pair",
		usage: strings.Join([]string{
			"  ur pair add [<device>] [--network=<name>]",
			"  ur pair rm <device> [--network=<name>]",
			"  ur pair ls [--network=<name>]",
		}, "\n"),
		summary: "pair this device's island with another device's, for reach alone, or unpair them",
		run:     runUrIslandPair,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urIslandPairMethods)
}

// The root's island pairing methods over target's daemon, and an app's setup of a paired receiver as the mail store.
func urIslandPairMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	devices, ok := target.(urDevicesTarget)
	if !ok || devices.devicesDaemon() == nil {
		return nil
	}
	return append(sidecar.DaemonStoragePairMethods(devices.devicesDaemon()), devices.devicesDaemon().MailStoreMethods()...)
}

// A device name that names nothing listed, or more than one.
var errUrIslandPairDevice = errors.New("no device listed by that name or id, or more than one: `ur pair ls` lists them")

// Runs the part of ur pair its first word names.
func runUrIslandPair(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network, _ := options.String("--network")
	device := urOptionString(options, "<device>")
	switch {
	case urOptionBool(options, "ls"):
		reply, err := urIslandPairings(ctx, cli, network)
		if err != nil {
			return err
		}
		urPrintIslandPairings(cli, reply.Pairings)
		return nil
	case urOptionBool(options, "rm"):
		return runUrIslandUnpair(ctx, cli, network, device)
	case device == "":
		return runUrIslandPairOpen(ctx, cli, network)
	default:
		return runUrIslandPairAdd(ctx, cli, network, device)
	}
}

// storage.pairings, a refusal as its error.
func urIslandPairings(ctx context.Context, cli *urCli, network string) (*sidecar.DaemonStoragePairReply, error) {
	reply := &sidecar.DaemonStoragePairReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodStoragePairings, &sidecar.DaemonStoragePairingsParams{Network: network}, false, reply); err != nil {
		return nil, err
	}
	if reply.Refusal != nil {
		return nil, urStorageRefusalError(reply.Refusal)
	}
	if reply.Pairings == nil {
		reply.Pairings = &sidecar.IslandPairings{}
	}
	return reply, nil
}

// A device as a line names it: its name with its id, or its id alone. The name is the other device's text, so nothing in it
// moves the cursor or turns the words of a question the person answers with yes.
func urIslandPairDeviceText(name string, sidecarId sidecar.Id) string {
	name = urSearchSafe(name)
	if name == "" {
		return sidecarId.String()
	}
	return fmt.Sprintf("%s (%s)", name, sidecarId)
}

// Both persons confirmed, and this device's admission of the other has not landed.
const urIslandPairWaitingText = "not paired with %s yet: both devices confirmed, and this device has not recorded it. It goes on trying (`ur pair ls` shows it)\n"

// What each state says to the person.
func urIslandPairStateText(pairing *sidecar.IslandPairing) string {
	switch pairing.State {
	case sidecar.IslandPairingOffered:
		return "offered by this device: run `ur pair add` for this device on the other one"
	case sidecar.IslandPairingIncoming:
		return "offered by the other device: `ur pair add` it here to accept"
	case sidecar.IslandPairingConfirming:
		switch {
		case pairing.FilingPending:
			return "not paired yet: confirmed on both devices, and waiting for this device to record it"
		case pairing.Confirmed:
			return "confirmed here: waiting for the other device to confirm the number"
		case pairing.PeerConfirmed:
			return "confirmed on the other device: `ur pair add` it here to compare the number"
		}
		return "compare the number on both devices"
	case sidecar.IslandPairingPaired:
		if pairing.Receiver {
			return "paired; the network's mail receiver"
		}
		return "paired"
	case sidecar.IslandPairingEnded:
		switch {
		case pairing.NotFiledByPeer:
			return "not paired: the other device could not record the pairing, and is refused here. `ur pair add` it to try again, or `ur pair rm` it"
		case pairing.NotFiled:
			return "not paired: this device could not record the pairing. `ur pair add` it to try again, or `ur pair rm` it"
		case pairing.UnpairNeedsConfirmation:
			return "the local unpairing expired before filing. Confirm it again with `ur pair rm`"
		case pairing.UnpairedByPeer:
			return "unpaired by the other device, which is refused here: `ur pair rm` it to end this island's side"
		case pairing.HandOffPending:
			return "unpaired here: the other device has not taken it yet"
		}
		return "ended"
	case sidecar.IslandPairingRetired:
		return "retired: the network has a network store"
	}
	return pairing.State
}

// Prints the pairings and the candidates.
func urPrintIslandPairings(cli *urCli, pairings *sidecar.IslandPairings) {
	if pairings.Open && 0 < pairings.OpenUntilMs {
		cli.printf("pairing is open on this device until %s\n", time.UnixMilli(pairings.OpenUntilMs).Format("15:04:05"))
	}
	if len(pairings.Pairings) == 0 {
		cli.printf("no pairings\n")
	}
	for _, pairing := range pairings.Pairings {
		cli.printf("%s\n    %s\n", urIslandPairDeviceText(pairing.DeviceName, pairing.PeerId), urIslandPairStateText(pairing))
		if pairing.Number != "" {
			urPrintIslandPairNumber(cli, pairing.Number)
		}
	}
	if 0 < len(pairings.Candidates) {
		cli.printf("devices this one may pair with:\n")
		for _, candidate := range pairings.Candidates {
			cli.printf("    %s\n", urIslandPairDeviceText(candidate.DeviceName, candidate.SidecarId))
		}
	}
}

// Prints a pairing number in §5.6's twelve groups, three lines of four.
func urPrintIslandPairNumber(cli *urCli, number string) {
	for _, line := range strings.Split(sidecar.FormatSafetyNumber(number), "\n") {
		cli.printf("    %s\n", line)
	}
}

// The one device text names among the pairings and candidates listed: its whole id, its device name, or a prefix of
// its id of 8 characters or more.
func urIslandPairDevice(pairings *sidecar.IslandPairings, text string) (sidecar.Id, string, error) {
	text = strings.TrimSpace(text)
	names := map[sidecar.Id]string{}
	for _, pairing := range pairings.Pairings {
		names[pairing.PeerId] = pairing.DeviceName
	}
	for _, candidate := range pairings.Candidates {
		names[candidate.SidecarId] = candidate.DeviceName
	}
	found := map[sidecar.Id]bool{}
	for sidecarId, name := range names {
		id := sidecarId.String()
		if strings.EqualFold(id, text) {
			return sidecarId, name, nil
		}
		if (name != "" && strings.EqualFold(name, text)) || (8 <= len(text) && strings.HasPrefix(strings.ToLower(id), strings.ToLower(text))) {
			found[sidecarId] = true
		}
	}
	if len(found) != 1 {
		return sidecar.Id{}, "", errUrIslandPairDevice
	}
	for sidecarId := range found {
		return sidecarId, names[sidecarId], nil
	}
	return sidecar.Id{}, "", errUrIslandPairDevice
}

// storage.pair, confirmed, a refusal as its error.
func urIslandPairCall(ctx context.Context, cli *urCli, params *sidecar.DaemonStoragePairParams) (*sidecar.DaemonStoragePairReply, error) {
	reply := &sidecar.DaemonStoragePairReply{}
	if err := cli.callDaemonUnlocking(ctx, sidecar.DaemonMethodStoragePair, params, reply); err != nil {
		return nil, err
	}
	if reply.Refusal != nil {
		if reason, ok := strings.CutPrefix(reply.Refusal.Code, sidecar.DaemonRecoveryUnlockPrefix); ok {
			return nil, &urExitError{code: urExitFailed, err: &urDeviceUnlockError{reason: sidecar.PersonUnlockReason(reason)}}
		}
		return nil, urStorageRefusalError(reply.Refusal)
	}
	if reply.Pairings == nil {
		reply.Pairings = &sidecar.IslandPairings{}
	}
	return reply, nil
}

// ur pair add with no device: opens pairing here, then lists who may be paired with and who has offered.
func runUrIslandPairOpen(ctx context.Context, cli *urCli, network string) error {
	confirmed, err := confirmOnTty(cli, "Open pairing on this device, so your network's other devices can offer to pair with it for a few minutes?")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	reply, err := urIslandPairCall(ctx, cli, &sidecar.DaemonStoragePairParams{Network: network})
	if err != nil {
		return err
	}
	urPrintIslandPairings(cli, reply.Pairings)
	cli.printf("to pair, run `ur pair add <device>` here and `ur pair add` for this device on the other one\n")
	return nil
}

// ur pair add <device>: the offer or its acceptance, the number, the person's comparison, and their answer.
func runUrIslandPairAdd(ctx context.Context, cli *urCli, network string, device string) error {
	listed, err := urIslandPairings(ctx, cli, network)
	if err != nil {
		return err
	}
	peerId, name, err := urIslandPairDevice(listed.Pairings, device)
	if err != nil {
		return err
	}
	peerText := urIslandPairDeviceText(name, peerId)
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("Pair this device with %s? Each then reaches the other's services under its own island's rules; neither gets the other's keys, storage or settings.", peerText))
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	reply, err := urIslandPairCall(ctx, cli, &sidecar.DaemonStoragePairParams{Network: network, Peer: &peerId})
	if err != nil {
		return err
	}
	pairing := reply.Pairing
	if pairing == nil || pairing.Number == "" {
		if pairing != nil && pairing.State == sidecar.IslandPairingPaired {
			cli.printf("already paired with %s\n", peerText)
			return nil
		}
		if pairing != nil && pairing.FilingPending {
			cli.printf(urIslandPairWaitingText, peerText)
			return nil
		}
		return errors.New("the daemon answered no pairing number: nothing was confirmed")
	}
	cli.printf("pairing number with %s:\n", peerText)
	urPrintIslandPairNumber(cli, pairing.Number)
	if pairing.State == sidecar.IslandPairingOffered {
		cli.printf("on the other device, run `ur pair add` for this device: it shows its number then\n")
	}
	match, err := confirmOnTty(cli, "Does the other device show exactly this number? Answer no if it shows another, or none.")
	if err != nil {
		// no answer is no confirmation: the pairing stays unconfirmed here and ends when pairing closes
		return err
	}
	params := &sidecar.DaemonStoragePairParams{Network: network, Peer: &peerId, Confirm: sidecar.DaemonStoragePairMismatch}
	if match {
		params.Confirm = sidecar.DaemonStoragePairMatch
	}
	reply, err = urIslandPairCall(ctx, cli, params)
	if err != nil {
		return err
	}
	switch {
	case !match:
		cli.printf("cancelled on both devices\n")
	case reply.Pairing != nil && reply.Pairing.State == sidecar.IslandPairingPaired:
		cli.printf("paired with %s\n", peerText)
	case reply.Pairing != nil && reply.Pairing.FilingPending:
		cli.printf(urIslandPairWaitingText, peerText)
	default:
		cli.printf("confirmed here; the pairing completes once the other device confirms the same number (`ur pair ls` shows it)\n")
	}
	return nil
}

// ur pair rm <device>: the person's yes on /dev/tty, then the confirmed call.
func runUrIslandUnpair(ctx context.Context, cli *urCli, network string, device string) error {
	listed, err := urIslandPairings(ctx, cli, network)
	if err != nil {
		return err
	}
	peerId, name, err := urIslandPairDevice(listed.Pairings, device)
	if err != nil {
		return err
	}
	peerText := urIslandPairDeviceText(name, peerId)
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("Unpair this device from %s? Neither then reaches the other's services; both stay in your network.", peerText))
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	reply := &sidecar.DaemonStoragePairReply{}
	if err := cli.callDaemonPresence(ctx, sidecar.DaemonMethodStorageUnpair, &sidecar.DaemonStorageUnpairParams{Network: network, Peer: peerId}, reply); err != nil {
		return err
	}
	if reply.Refusal != nil {
		return urStorageRefusalError(reply.Refusal)
	}
	switch {
	case reply.Pairing != nil && reply.Pairing.UnpairNeedsConfirmation:
		cli.printf("the unpairing from %s expired before filing. Confirm it again with `ur pair rm`\n", peerText)
	case reply.Pairing != nil && reply.Pairing.HandOffPending:
		cli.printf("unpaired from %s here; the other device takes it once it is online\n", peerText)
	default:
		cli.printf("unpaired from %s\n", peerText)
	}
	return nil
}
