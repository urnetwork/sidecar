// ur listeners (DESIGN-COMPUTE §26.10's ur row, §26.6, §15.1; R-LSTN-1, R-LSTN-4; LSTN-M13-13): the network's listeners
// from the terminal, over the daemon's listeners methods (the root's listeners_daemon.go).
//
//	ur listeners [--json] [--all] [--device=<name>]
//	    every device's entries as `ip:port (description)`, grouped by device, this device first, then its person's other
//	    devices, each member's and the tagged sidecars, each with its private name, kind, list age and this device's
//	    badge; --all adds this device's own view and, asked live, the person's other devices' own-view and hidden
//	    entries; --device one device alone. Before the person has acknowledged listeners:publish its whole text shows on
//	    /dev/tty and "I understand" there acknowledges it (ur disclosures ack's); once it stands, a device that lists
//	    its sockets shows its own list there first and asks to confirm it (§26.6), which listeners.confirm takes
//	ur listeners label <port>[/udp] <text> [--type=<service>]    the person's word for a port, its Bonjour type with
//	ur listeners label <port>[/udp] --clear                      --type (none keeps it from Bonjour browsers)
//	ur listeners hide <port>[/udp] | device                      out of the list and the listeners rule at once, one set
//	                                                             with ur bridge discovery hide
//	ur listeners unhide <port>[/udp] | device                    back in both, the person's act
//	ur listeners refresh [<device>]                              asks a device live; alone, the person's other devices
//	                                                             and this one's own tables
//
// label and unhide, and the first list's confirmation, are the person's acts: each is confirmed on /dev/tty and sent as
// a Confirm method, which the daemon refuses to a caller with a harness process among its ancestors (§26.6). §26.10's
// `--device` for the whole device is spelled `device` here, as `ur bridge discovery hide device` spells it, since one
// option cannot also take `--device=<name>`. --json keeps every description as the listing device's words
// (listing_device_description) and every address the config's, never a file's.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// ur listeners's forms.
const urListenersUsage = "  ur listeners [--json] [--all] [--device=<name>] [--network=<name>]\n" +
	"  ur listeners label <port> <text> [--type=<service>] [--network=<name>]\n" +
	"  ur listeners label <port> --clear [--network=<name>]\n" +
	"  ur listeners hide <port> [--network=<name>]\n" +
	"  ur listeners unhide <port> [--network=<name>]\n" +
	"  ur listeners refresh [<device>] [--network=<name>]"

// The disclosure listing waits for (§26.6).
const urListenersDisclosureId = "listeners:publish"

// The word a hide or unhide takes for the whole device.
const urListenersWholeDevice = "device"

// A command line ur listeners cannot take.
var errUrListenersUsage = errors.New("ur listeners: see ur listeners --help")

// Registers ur listeners and its ur status section.
func init() {
	registerUrCommand(&urCommand{
		name:    "listeners",
		usage:   urListenersUsage,
		summary: "the services the network's devices listen on, as ip:port (description), and whether this device may reach each",
		run:     runUrListeners,
	})
	urStatusSections = append(urStatusSections, printUrStatusListeners)
}

func runUrListeners(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network, _ := options.String("--network")
	port, _ := options.String("<port>")
	switch {
	case options["label"] == true:
		text, _ := options.String("<text>")
		serviceType, _ := options.String("--type")
		clear, _ := options.Bool("--clear")
		return runUrListenersLabel(ctx, cli, network, port, text, serviceType, clear)
	case options["hide"] == true:
		return runUrListenersHide(ctx, cli, network, port, false)
	case options["unhide"] == true:
		return runUrListenersHide(ctx, cli, network, port, true)
	case options["refresh"] == true:
		device, _ := options.String("<device>")
		return runUrListenersRefresh(ctx, cli, network, device)
	}
	asJson, _ := options.Bool("--json")
	all, _ := options.Bool("--all")
	device, _ := options.String("--device")
	return runUrListenersList(ctx, cli, network, asJson, all, device)
}

// The listing (the file's first row), after the first run's acts.
func runUrListenersList(ctx context.Context, cli *urCli, network string, asJson bool, all bool, device string) error {
	if err := runUrListenersFirstRun(ctx, cli, network); err != nil {
		return err
	}
	reply := &sidecar.DaemonListenersListReply{}
	params := &sidecar.DaemonListenersListParams{Network: network, All: all, Device: device}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodListenersList, params, false, reply); err != nil {
		return urListenersError(err)
	}
	if asJson {
		data, err := json.MarshalIndent(reply, "", "  ")
		if err != nil {
			return err
		}
		cli.printf("%s\n", data)
		return nil
	}
	printUrListeners(cli, reply)
	return nil
}

// §26.6's first run at a terminal: the disclosure while the person has not acknowledged it, then, on a device that
// lists its sockets, its own first list to confirm. Each act is the person's on /dev/tty; without one, or with a no,
// the listing goes on and says what still waits.
func runUrListenersFirstRun(ctx context.Context, cli *urCli, network string) error {
	status := &sidecar.DaemonListenersStatusReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodListenersStatus, &sidecar.DaemonListenersStatusParams{Network: network}, false, status); err != nil {
		// a daemon that lists nothing here, or no network, lists what it can below
		return nil
	}
	if !status.Bound {
		return nil
	}
	acknowledged := status.Withheld != "disclosure"
	if !acknowledged && !status.Network {
		if err := urAskDisclosureOnTty(ctx, cli, network, urListenersDisclosureId); err != nil {
			fmt.Fprintf(cli.stderr, "listeners:  %s; this device publishes nothing until it is acknowledged\n", sidecar.HarnessSanitizeLine(err.Error()))
			return nil
		}
		acknowledged = true
	}
	if !acknowledged || !status.ListsSockets || status.Confirmed {
		return nil
	}
	own := &sidecar.DaemonListenersListReply{}
	params := &sidecar.DaemonListenersListParams{Network: network, All: true}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodListenersList, params, false, own); err != nil {
		return urListenersError(err)
	}
	tty, err := cli.openTty()
	if err != nil {
		fmt.Fprintf(cli.stderr, "listeners:  this device publishes nothing until its person confirms its own first list: run ur listeners at its terminal\n")
		return nil
	}
	fmt.Fprintf(tty, "This device's own list. Every device of the network sees what it lists, and may connect to it unless the network's policy says otherwise:\n")
	for _, device := range own.Devices {
		if device.Group != string(sidecar.ListenersGroupThisDevice) {
			continue
		}
		for _, entry := range device.Entries {
			fmt.Fprintf(tty, "  %s\n", urListenersEntryLine(entry))
		}
	}
	tty.Close()
	confirmed, err := confirmOnTty(cli, "Publish this device's list to the network? Hide an entry first with ur listeners hide <port>.")
	if err != nil {
		fmt.Fprintf(cli.stderr, "listeners:  this device publishes nothing until its person confirms its own first list: %s\n", sidecar.HarnessSanitizeLine(err.Error()))
		return nil
	}
	if !confirmed {
		fmt.Fprintf(cli.stderr, "listeners:  not confirmed: this device publishes nothing yet\n")
		return nil
	}
	reply := &sidecar.DaemonListenersStatusReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodListenersConfirm, &sidecar.DaemonListenersConfirmParams{Network: network}, true, reply); err != nil {
		return urListenersError(err)
	}
	return nil
}

// A label set or cleared, on the person's confirmation.
func runUrListenersLabel(ctx context.Context, cli *urCli, network string, port string, text string, serviceType string, clear bool) error {
	if _, _, err := sidecar.ParseListenersPort(port); err != nil {
		return errUrListenersUsage
	}
	question := fmt.Sprintf("Label %s %q for every device of the network to read?", port, text)
	if clear {
		question = fmt.Sprintf("Clear the label of %s?", port)
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		return &urExitError{code: urExitFailed, err: fmt.Errorf("not confirmed: %s keeps its label", port)}
	}
	params := &sidecar.DaemonListenersLabelParams{Network: network, Port: port, Text: text, Type: serviceType, Clear: clear}
	reply := &sidecar.DaemonListenersStatusReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodListenersLabel, params, true, reply); err != nil {
		return urListenersError(err)
	}
	if clear {
		cli.printf("cleared    %s\n", port)
	} else {
		cli.printf("labeled    %s\n", port)
	}
	return nil
}

// A port or the whole device hidden at once, or, on the person's confirmation, shown again.
func runUrListenersHide(ctx context.Context, cli *urCli, network string, port string, unhide bool) error {
	device := port == urListenersWholeDevice
	if !device {
		if _, _, err := sidecar.ParseListenersPort(port); err != nil {
			return errUrListenersUsage
		}
	}
	reply := &sidecar.DaemonListenersStatusReply{}
	if !unhide {
		var err error
		if device {
			err = cli.callDaemon(ctx, sidecar.DaemonMethodListenersHideDevice, &sidecar.DaemonListenersHideDeviceParams{Network: network, Hidden: true}, false, reply)
		} else {
			err = cli.callDaemon(ctx, sidecar.DaemonMethodListenersHide, &sidecar.DaemonListenersPortParams{Network: network, Port: port}, false, reply)
		}
		if err != nil {
			return urListenersError(err)
		}
		cli.printf("hidden     %s\n", port)
		return nil
	}
	question := fmt.Sprintf("Unhide %s? Every device of the network sees it again, and may connect to it unless the network's policy says otherwise.", port)
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		return &urExitError{code: urExitFailed, err: fmt.Errorf("not confirmed: %s stays hidden", port)}
	}
	if device {
		err = cli.callDaemon(ctx, sidecar.DaemonMethodListenersHideDevice, &sidecar.DaemonListenersHideDeviceParams{Network: network, Hidden: false}, true, reply)
	} else {
		err = cli.callDaemon(ctx, sidecar.DaemonMethodListenersUnhide, &sidecar.DaemonListenersPortParams{Network: network, Port: port}, true, reply)
	}
	if err != nil {
		return urListenersError(err)
	}
	cli.printf("unhidden   %s\n", port)
	return nil
}

// One device asked live, or the person's other devices and this one's own tables.
func runUrListenersRefresh(ctx context.Context, cli *urCli, network string, device string) error {
	reply := &sidecar.DaemonListenersListReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodListenersRefresh, &sidecar.DaemonListenersRefreshParams{Network: network, Device: device}, false, reply); err != nil {
		return urListenersError(err)
	}
	if device != "" {
		cli.printf("refreshed  %s\n", device)
		return nil
	}
	if 0 < reply.UnansweredCount {
		cli.printf("refreshed  this device; %d of its person's other devices did not answer\n", reply.UnansweredCount)
		return nil
	}
	cli.printf("refreshed  this device and its person's other devices\n")
	return nil
}

// A daemon's refusal as the person reads it: a device not found named so, the rest as given.
func urListenersError(err error) error {
	if err != nil && strings.Contains(err.Error(), sidecar.ErrListenersDeviceNotFound.Error()) {
		return fmt.Errorf("not found: %w", err)
	}
	return err
}

// The listing for a person: each device's line, then its entries'.
func printUrListeners(cli *urCli, reply *sidecar.DaemonListenersListReply) {
	if !reply.RepoStands {
		cli.printf("the network has no listeners repo yet, so only this device's own list shows\n")
	}
	if 0 < reply.UnansweredCount {
		cli.printf("%d of this person's other devices did not answer a live ask\n", reply.UnansweredCount)
	}
	for _, device := range reply.Devices {
		cli.printf("%s\n", urListenersDeviceLine(device))
		for _, entry := range device.Entries {
			cli.printf("  %s\n", urListenersEntryLine(entry))
		}
	}
}

// A device's line: its name, group, private name, address and list's age, and why it lists nothing where it does not.
func urListenersDeviceLine(device *sidecar.DaemonListenersDevice) string {
	name := device.ClientName
	if name == "" {
		name = device.SidecarId.String()
	}
	group := strings.ReplaceAll(device.Group, "_", " ")
	parts := []string{name, group}
	if device.PrivateName != "" {
		parts = append(parts, device.PrivateName)
	}
	address := device.Address
	if address == "" {
		address = "no address"
	}
	parts = append(parts, address)
	switch {
	case device.Suspended:
		parts = append(parts, "suspended")
	case !device.Listed:
		parts = append(parts, "no list yet")
	default:
		parts = append(parts, "list "+urListenersAge(time.Duration(device.AgeMs)*time.Millisecond))
	}
	if device.Badge != nil {
		parts = append(parts, urListenersBadgeText(device.Badge))
	} else if device.Withheld != "" {
		parts = append(parts, "withheld "+strings.ReplaceAll(device.Withheld, "_", " "))
	}
	if device.Truncated {
		parts = append(parts, "truncated")
	}
	return strings.Join(parts, "  ")
}

// An entry's line: `ip:port (description)`, its private name, kind and protocol, and this device's badge.
func urListenersEntryLine(entry *sidecar.DaemonListenersEntry) string {
	endpoint := entry.Endpoint
	if endpoint == "" {
		endpoint = fmt.Sprintf(":%d", entry.Port)
	}
	described := []string{}
	if entry.ListingDeviceDescription != "" {
		described = append(described, sidecar.HarnessSanitizeLine(entry.ListingDeviceDescription))
	}
	switch {
	case entry.To != "":
		described = append(described, "→ "+sidecar.HarnessSanitizeLine(entry.To))
	case entry.Target != "":
		described = append(described, "→ "+sidecar.HarnessSanitizeLine(entry.Target))
	}
	line := endpoint
	if 0 < len(described) {
		line += " (" + strings.Join(described, ", ") + ")"
	}
	parts := []string{line}
	if entry.Named != "" {
		parts = append(parts, entry.Named)
	}
	parts = append(parts, entry.Kind+"/"+entry.Protocol)
	if entry.Shadowed {
		parts = append(parts, "shadowed by a map")
	}
	if entry.V4Uncertain {
		parts = append(parts, "v4?")
	}
	if entry.Badge != nil {
		parts = append(parts, urListenersBadgeText(entry.Badge))
	}
	return strings.Join(parts, "  ")
}

// A badge in words (§26.7's table).
func urListenersBadgeText(badge *sidecar.DaemonListenersBadge) string {
	words := func(text string) string {
		return strings.ReplaceAll(text, "_", " ")
	}
	switch badge.Kind {
	case string(sidecar.ListenersBadgeReachable):
		if badge.GrantId != "" {
			return "reachable (rule, grant " + badge.GrantId + ")"
		}
		if badge.Admits != "" {
			return "reachable (" + words(badge.Admits) + ")"
		}
		return "reachable"
	case string(sidecar.ListenersBadgeBlocked):
		text := "blocked"
		switch badge.Fix {
		case string(sidecar.ListenersFixNoListenersRule):
			text += " (no listeners rule: an admin may add it)"
		case string(sidecar.ListenersFixNarrowed):
			text += " (an admin's rule leaves this device out)"
		case string(sidecar.ListenersFixNetworkAck):
			text += " (waits for an Owner's or Admin's acknowledgment of listeners:publish for the network)"
		case string(sidecar.ListenersFixUnevaluated):
			text += " (not evaluated here)"
		}
		if badge.Ask {
			text += ", ask with ur approve"
		}
		return text
	case string(sidecar.ListenersBadgeWaiting):
		switch badge.Waiting {
		case "disclosure":
			return "waiting (its person has not acknowledged listeners:publish)"
		case "device":
			return "waiting (its person has not confirmed its own first list there)"
		case "network_ack":
			return "waiting (no Owner or Admin has acknowledged listeners:publish for the network)"
		}
		return "waiting (no list yet)"
	}
	return words(badge.Kind)
}

// A list's age as a person reads it.
func urListenersAge(age time.Duration) string {
	switch {
	case age < time.Minute:
		return "now"
	case age < time.Hour:
		return fmt.Sprintf("%dm old", int(age/time.Minute))
	case age < 24*time.Hour:
		return fmt.Sprintf("%dh old", int(age/time.Hour))
	}
	return fmt.Sprintf("%dd old", int(age/(24*time.Hour)))
}

// ur status's lines: each hosted network's listeners, what they wait for and its fix (§26.6: ur daemon alone waits). A
// daemon that does not answer the method prints nothing.
func printUrStatusListeners(ctx context.Context, cli *urCli) {
	reply := &urStatusListenersReply{}
	if err := cli.callDaemon(ctx, urMethodStatusListeners, struct{}{}, false, reply); err != nil {
		return
	}
	for _, network := range reply.Networks {
		status := network.Status
		switch {
		case status == nil:
		case status.Waits != "":
			fmt.Fprintf(cli.stdout, "listeners:  network %s: waits for %s (%s)\n", network.NetworkId, status.Waits, status.Fix)
		default:
			fmt.Fprintf(cli.stdout, "listeners:  network %s: publishes, %d listed\n", network.NetworkId, status.ListedCount)
		}
	}
}
