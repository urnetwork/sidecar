// ur listeners (DESIGN-COMPUTE §26.10's ur row, §26.6, §15.1; R-LSTN-1, R-LSTN-4; LSTN-M13-13): the network's listeners
// from the terminal, over the daemon's listeners methods (the root's listeners_daemon.go).
//
//	ur listeners [--json] [--all] [--device=<name>]
//	    Listeners().List's answer (§26.8), which every surface shows (D-LSTN-14), read through listeners.view: every
//	    device's entries as `ip:port (description)`, grouped by device, this device first, then its person's other
//	    devices, each member's and the tagged sidecars, each with its private name, kind, list age and this device's
//	    badge. An island refreshes on every opening. Elsewhere --all asks live first. It adds the own-view and hidden
//	    entries; --device one device alone, named as the daemon's methods name one; --json the answer itself. Before the
//	    person has acknowledged listeners:publish its whole text shows on /dev/tty and "I understand" there acknowledges
//	    it (ur disclosures ack's); once it stands, a device that lists its sockets shows its own list there first and
//	    asks to confirm it (§26.6), which listeners.confirm takes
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
// option cannot also take `--device=<name>`. --json prints List's answer as the apps read it: every description is the
// listing device's words, its source in desc_by, and every address the config's, never a file's.

package cli

import (
	"context"
	"encoding/json"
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
// A port that is none.
func urListenersPortError(port string) error {
	return &urExitError{code: urExitUsage, err: fmt.Errorf("%q is no port: one is a number, as in 3000, 3000/tcp or 51820/udp", port)}
}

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

// The listing (the file's first row), after the first run's acts: List's answer, with --all the person's other devices
// asked live first and the own view added; --device one device alone.
func runUrListenersList(ctx context.Context, cli *urCli, network string, asJson bool, all bool, device string) error {
	if err := runUrListenersFirstRun(ctx, cli, network); err != nil {
		return err
	}
	unanswered := 0
	refresh := func() error {
		refreshed := &sidecar.DaemonListenersListReply{}
		params := &sidecar.DaemonListenersRefreshParams{Network: network}
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodListenersRefresh, params, false, refreshed); err != nil {
			return urListenersError(err)
		}
		unanswered = refreshed.UnansweredCount
		return nil
	}
	if all {
		if err := refresh(); err != nil {
			return err
		}
	}
	list, err := urListenersView(ctx, cli, network, all)
	if err != nil {
		return err
	}
	if !all && list.Lists == sidecar.ListenersAppListsOwn {
		// An island only sees other islands by the live ask. Refresh once, still omitting every own-view entry.
		if err := refresh(); err != nil {
			return err
		}
		list, err = urListenersView(ctx, cli, network, false)
		if err != nil {
			return err
		}
	}
	if device != "" {
		named, err := urListenersDeviceNamed(list, device)
		if err != nil {
			return err
		}
		list.Devices = []*sidecar.ListenersAppDevice{named}
	}
	if asJson {
		data, err := json.MarshalIndent(list, "", "  ")
		if err != nil {
			return err
		}
		cli.printf("%s\n", data)
		return nil
	}
	printUrListeners(cli, list, unanswered, time.Now())
	return nil
}

// List's answer from the daemon (listeners.view), with the own-view and hidden entries where includeOwnView asks.
func urListenersView(ctx context.Context, cli *urCli, network string, includeOwnView bool) (*sidecar.ListenersAppList, error) {
	list := &sidecar.ListenersAppList{}
	params := &sidecar.DaemonListenersViewParams{Network: network, IncludeOwnView: includeOwnView}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodListenersView, params, false, list); err != nil {
		return nil, urListenersError(err)
	}
	return list, nil
}

// The device of list a person names, as the daemon's methods name one: its sidecar id, or the client name or private
// name, case aside, that one device alone holds; not found otherwise.
func urListenersDeviceNamed(list *sidecar.ListenersAppList, name string) (*sidecar.ListenersAppDevice, error) {
	found := []*sidecar.ListenersAppDevice{}
	sidecarId, idErr := sidecar.ParseId(name)
	for _, device := range list.Devices {
		if idErr == nil {
			if device.Sidecar == sidecarId.String() {
				found = append(found, device)
			}
			continue
		}
		if (device.Name != "" && strings.EqualFold(device.Name, name)) || (device.PrivateName != "" && strings.EqualFold(device.PrivateName, name)) {
			found = append(found, device)
		}
	}
	if len(found) != 1 {
		return nil, fmt.Errorf("not found: %w", sidecar.ErrListenersDeviceNotFound)
	}
	return found[0], nil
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
	own, err := urListenersView(ctx, cli, network, true)
	if err != nil {
		return err
	}
	tty, err := cli.openTty()
	if err != nil {
		fmt.Fprintf(cli.stderr, "listeners:  this device publishes nothing until its person confirms its own first list: run ur listeners at its terminal\n")
		return nil
	}
	fmt.Fprintf(tty, "This device's own list. Every device of the network sees what it lists, and may connect to it unless the network's policy says otherwise:\n")
	for _, device := range own.Devices {
		if device.Whose != string(sidecar.ListenersGroupThisDevice) {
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
		return urListenersPortError(port)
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
			return urListenersPortError(port)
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

// The listing for a person: what listeners:publish waits for, the person's devices a live ask did not reach, then each
// device's line and its entries'. now ages each list.
func printUrListeners(cli *urCli, list *sidecar.ListenersAppList, unanswered int, now time.Time) {
	switch list.Disclosure {
	case sidecar.ListenersAppDisclosureRequired:
		cli.printf("listeners:publish is not acknowledged: this device publishes nothing until it is\n")
	case sidecar.ListenersAppDisclosureGrace:
		cli.printf("listeners:publish has a new version: this device publishes through its grace, then nothing until it is acknowledged\n")
	}
	if 0 < unanswered {
		if list.Lists == sidecar.ListenersAppListsOwn {
			cli.printf("%d other devices did not answer a live ask\n", unanswered)
		} else {
			cli.printf("%d of this person's other devices did not answer a live ask\n", unanswered)
		}
	}
	for _, device := range list.Devices {
		cli.printf("%s\n", urListenersDeviceLine(device, now))
		for _, entry := range device.Entries {
			cli.printf("  %s\n", urListenersEntryLine(entry))
		}
	}
}

// A device's line: its name, whose it is, its private name, address and list's age at now, and its badge or why it lists
// nothing.
func urListenersDeviceLine(device *sidecar.ListenersAppDevice, now time.Time) string {
	name := device.Name
	if name == "" {
		name = device.Sidecar
	}
	parts := []string{name, strings.ReplaceAll(device.Whose, "_", " ")}
	if device.PrivateName != "" {
		parts = append(parts, device.PrivateName)
	}
	address := device.Address
	if address == "" {
		address = "no address"
	}
	parts = append(parts, address)
	updated, listed := sidecar.ListenersAppTime(device.Updated)
	switch {
	case device.Suspended:
		parts = append(parts, "suspended")
	case !listed && device.Badge == sidecar.ListenersAppBadgeWord(sidecar.ListenersBadgeOffline):
		// Its offline badge below describes the unanswered live ask.
	case !listed:
		parts = append(parts, "no list yet")
	case device.AskedLive:
		parts = append(parts, "asked live "+urListenersAge(now.Sub(updated)))
	default:
		parts = append(parts, "list "+urListenersAge(now.Sub(updated)))
	}
	switch {
	case device.Badge != "":
		parts = append(parts, urListenersBadgeText(device.Badge, "", false, device.Waiting))
	case device.Withheld != nil:
		parts = append(parts, "withheld "+strings.ReplaceAll(*device.Withheld, "_", " "))
	}
	if device.Truncated {
		parts = append(parts, "truncated")
	}
	return strings.Join(parts, "  ")
}

// An entry's line: `ip:port (description)`, its private name, kind and protocol, and this device's badge.
func urListenersEntryLine(entry *sidecar.ListenersAppEntry) string {
	endpoint := entry.Address
	if endpoint == "" {
		endpoint = fmt.Sprintf(":%d", entry.Port)
	}
	described := []string{}
	if entry.Desc != "" {
		described = append(described, sidecar.HarnessSanitizeLine(entry.Desc))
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
	if entry.PrivateName != "" {
		parts = append(parts, entry.PrivateName)
	}
	parts = append(parts, entry.Kind+"/"+entry.Proto)
	if entry.Shadowed {
		parts = append(parts, "shadowed by a map")
	}
	if entry.V4Uncertain {
		parts = append(parts, "v4?")
	}
	if entry.Badge != "" {
		parts = append(parts, urListenersBadgeText(entry.Badge, entry.Rule, entry.Ask, ""))
	}
	return strings.Join(parts, "  ")
}

// A badge of List's answer in words (§26.7's table): a reachable entry's rule, a blocked one's fix and whether this
// device may ask, and a waiting device's missing act.
func urListenersBadgeText(badge string, rule string, ask bool, waiting string) string {
	switch badge {
	case sidecar.ListenersAppBadgeWord(sidecar.ListenersBadgeReachable):
		if rule != "" {
			return "reachable (" + rule + ")"
		}
		return "reachable"
	case sidecar.ListenersAppBadgeWord(sidecar.ListenersBadgeBlocked):
		text := "blocked"
		switch rule {
		case sidecar.ListenersAppFixWord(sidecar.ListenersFixNoListenersRule):
			text += " (no listeners rule: an admin may add it)"
		case sidecar.ListenersAppFixWord(sidecar.ListenersFixNarrowed):
			text += " (an admin's rule leaves this device out)"
		case sidecar.ListenersAppFixWord(sidecar.ListenersFixNetworkAck):
			text += " (waits for an Owner's or Admin's acknowledgment of listeners:publish for the network)"
		}
		if ask {
			text += ", ask with ur approve"
		}
		return text
	case sidecar.ListenersAppBadgeWord(sidecar.ListenersBadgeWaiting):
		switch waiting {
		case "disclosure":
			return "waiting (its person has not acknowledged listeners:publish)"
		case "device":
			return "waiting (its person has not confirmed its own first list there)"
		case "network_ack":
			return "waiting (no Owner or Admin has acknowledged listeners:publish for the network)"
		}
		return "waiting (no list yet)"
	}
	return strings.ReplaceAll(badge, "_", " ")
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
			cli.printf("listeners:  network %s: waits for %s (%s)\n", network.NetworkId, status.Waits, status.Fix)
		default:
			cli.printf("listeners:  network %s: publishes, %d listed\n", network.NetworkId, status.ListedCount)
		}
	}
}
