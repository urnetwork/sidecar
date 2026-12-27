// ur bridge invite, ur bridge accept-invite and ur bridge activate (§17.9, §17.11; BRIDGE-M6-03; QD-831): a share from
// the terminal. Each is an admin's, and a person's confirmation: each asks on the terminal before the daemon acts, and
// the daemon runs none for an agent.
//
//	ur bridge invite <target>...       shares what hosts of this network reach with one other network. A target is
//	                                   <host>=<cidr>[,tcp:<port>[-<port>]|,udp:<port>[-<port>]]: the host by its id,
//	                                   private name or overlay address, and the IPv4 prefix it reaches. Prints the
//	                                   share's id and the invite's code. The code is shown once: this device keeps
//	                                   none, and whoever holds it can accept the invite
//	ur bridge accept-invite <code>     shows on the terminal what another network's invite offers, claiming nothing and
//	                                   telling that network nothing, and asks; on a yes accepts exactly that: gives each
//	                                   target an alias in this network's block and tells the other network. Prints the
//	                                   aliases and the ShareKey's fingerprint, or why there was no room
//	ur bridge activate <share_id> [--for=<time>]
//	                                   the inviting network's approving admin, on a device that made the invite:
//	                                   shows the accepted share on the terminal (the other network, each target with
//	                                   its alias, the ShareKey's fingerprint, both tables' hashes), asks, and on a yes
//	                                   activates exactly what was shown, for 1h, 1d, 7d (when none is named) or 30d; a
//	                                   share that changed in between is refused
//	ur bridge shares                   the shares this network gives and takes, each with where it stands
//	ur bridge use <share_id>           asks that this device may use a share this network took
//	ur bridge end <share_id>           ends a share from either side, at once and also while the other network is
//	                                   offline, or withdraws an invite, whose code then stops working
//	                                   (ur bridge close <share_id> does the same)
//
// The code reaches the terminal alone; the daemon's logs name opaque ids (I-13). activate needs a terminal before it
// reads the share, and shows the share there rather than on stdout: what the person confirms reaches the person, and
// no process reading ur's output sees it.

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

// The usage lines ur bridge adds for shares.
var urBridgeShareUsage = []string{
	"  ur bridge invite <target>... [--network=<name>]",
	"  ur bridge accept-invite <code> [--network=<name>]",
	"  ur bridge activate <share_id> [--for=<time>] [--network=<name>]",
	"  ur bridge shares [--json] [--network=<name>]",
	"  ur bridge use <share_id> [--network=<name>]",
	"  ur bridge end <share_id> [--network=<name>]",
}

// --for's words, the preset among them when none is typed.
var urBridgeShareLifetimeSeconds = map[string]int64{"1h": 3600, "1d": 86400, "7d": 7 * 86400, "30d": 30 * 86400}

const urBridgeShareDefaultLifetime = "7d"

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urBridgeShareMethods)
}

// The share methods of a network's daemon target, beside urBridgeMethods'.
func urBridgeShareMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	network, ok := target.(*urDaemonNetwork)
	if !ok {
		return nil
	}
	bridges := network.sharedDaemonBridges()
	if bridges == nil {
		return nil
	}
	return bridges.ShareMethods()
}

// One invite target as typed: <host>=<cidr>[,tcp:<port>[-<port>]|,udp:<port>[-<port>]].
func parseUrBridgeShareTarget(text string) (*sidecar.DaemonBridgeShareTargetParams, error) {
	usage := fmt.Errorf("%q is not a target like laptop=192.168.7.0/24 or laptop=100.80.3.7/32,tcp:443", text)
	spec, ports, hasPorts := strings.Cut(text, ",")
	host, cidr, ok := strings.Cut(spec, "=")
	if !ok || host == "" {
		return nil, usage
	}
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil || !prefix.Addr().Is4() {
		return nil, usage
	}
	target := &sidecar.DaemonBridgeShareTargetParams{Host: host, Prefix: prefix.Masked().String()}
	if !hasPorts {
		return target, nil
	}
	protocol, portRange, ok := strings.Cut(ports, ":")
	if !ok || (protocol != "tcp" && protocol != "udp") {
		return nil, usage
	}
	first, last, ranged := strings.Cut(portRange, "-")
	firstPort, err := parseUrBridgePort(first)
	if err != nil {
		return nil, usage
	}
	lastPort := firstPort
	if ranged {
		if lastPort, err = parseUrBridgePort(last); err != nil || lastPort < firstPort {
			return nil, usage
		}
	}
	target.Protocol, target.FirstPort, target.LastPort = protocol, uint32(firstPort), uint32(lastPort)
	return target, nil
}

func runUrBridgeInvite(ctx context.Context, cli *urCli, network string, targets []string) error {
	params := &sidecar.DaemonBridgeInviteParams{Network: network}
	for _, text := range targets {
		target, err := parseUrBridgeShareTarget(text)
		if err != nil {
			return err
		}
		params.Targets = append(params.Targets, target)
	}
	if len(params.Targets) == 0 {
		return errUrBridgeUsage
	}
	question := fmt.Sprintf("Invite one other network to reach %s? Its admin sees these addresses, and reaches them once you activate the share.", strings.Join(targets, ", "))
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		return &urExitError{code: urExitFailed, err: errors.New("not confirmed: nothing was shared")}
	}
	reply := &sidecar.DaemonBridgeInviteReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodBridgeInvite, params, true, reply); err != nil {
		return err
	}
	cli.printf("share      %s\n", reply.ShareId)
	cli.printf("code       %s\n", reply.Code)
	if reply.ExpireTime != nil {
		cli.printf("expires    %s\n", reply.ExpireTime.UTC().Format("2006-01-02 15:04 UTC"))
	}
	cli.printf("Give the code to the other network's admin, who runs ur bridge accept-invite <code>. It is shown once: this device keeps no copy, and anyone who holds it can accept the invite.\n")
	return nil
}

func runUrBridgeAcceptInvite(ctx context.Context, cli *urCli, network string, code string) error {
	// held to its form before any question, and never echoed
	if _, err := sidecar.ParseBridgeShareCode(code); err != nil {
		return errors.New("that is not an invite's code: paste the code ur bridge invite printed")
	}
	// a caller with no terminal is refused before the invite is read: what it offers is the person's to see
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: ur bridge accept-invite needs a person on a terminal: %w", errUrNoTty, err)
	}
	tty.Close()
	offer := &sidecar.BridgeShareOffer{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodBridgeLookInvite, &sidecar.DaemonBridgeLookInviteParams{Network: network, Code: code}, true, offer); err != nil {
		return urBridgeShareRefusal(err, "the invite was not read")
	}
	if offer.Digest == "" || len(offer.Targets) == 0 {
		return errors.New("the daemon answered no invite")
	}
	tty, err = cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	printUrBridgeShareOffer(tty, offer)
	tty.Close()
	switch offer.Refused {
	case "":
	case sidecar.BridgeShareReasonTooLarge:
		return &urExitError{code: urExitFailed, err: errors.New("a target is wider than the /17 a network keeps for others' addresses, so it can't be accepted. The other network was told nothing: ask for an invite with narrower targets")}
	default:
		return &urExitError{code: urExitFailed, err: errors.New("this network has no room for these targets, so it can't be accepted. The other network was told nothing: end a share you no longer need, or ask for fewer or narrower targets")}
	}
	confirmed, err := confirmOnTty(cli, "Accept this invite? Each target above gets an address in this network's block. The other network sees this network's name, and reaches nothing here.")
	if err != nil {
		return err
	}
	if !confirmed {
		return &urExitError{code: urExitFailed, err: errors.New("not confirmed: the invite was not accepted, and the other network was told nothing")}
	}
	reply := &sidecar.DaemonBridgeAcceptInviteReply{}
	params := &sidecar.DaemonBridgeAcceptInviteParams{Network: network, Code: code, Digest: offer.Digest}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodBridgeAcceptInvite, params, true, reply); err != nil {
		return urBridgeShareRefusal(err, "the invite was not accepted")
	}
	switch sidecar.BridgeShareAcceptStatus(reply.Status) {
	case sidecar.BridgeShareAcceptStatusActive:
		if reply.ShareId != nil {
			cli.printf("share      %s\n", reply.ShareId)
		}
		if reply.SharingNetworkId != nil {
			cli.printf("from       network %s\n", reply.SharingNetworkId)
		}
		for _, alias := range reply.Aliases {
			cli.printf("alias      target %d at %s of this network's block\n", alias.Index, formatUrBridgeShareAlias(alias))
		}
		cli.printf("Accepted. The share carries traffic once the other network's admin activates it.\n")
		if reply.ShareKeyFingerprint != "" {
			cli.printf("share key  %s\n", reply.ShareKeyFingerprint)
			cli.printf("That admin is shown this fingerprint before activating: read it to them to compare.\n")
		}
		if reply.ShareId != nil {
			cli.printf("ur bridge use %s lets this device use it.\n", reply.ShareId)
		}
		return nil
	case sidecar.BridgeShareAcceptStatusRefusedTooLarge:
		return &urExitError{code: urExitFailed, err: fmt.Errorf(
			"the invite was refused and the other network told: target %d is a /%s, wider than the /17 a network keeps for aliases. Ask for an invite with narrower targets",
			reply.RefusedIndex, strconv.FormatUint(uint64(reply.RefusedLength), 10))}
	case sidecar.BridgeShareAcceptStatusRefusedNoSpace:
		largest := "no free block"
		if 0 < reply.LargestFreeLength && reply.LargestFreeLength <= 32 {
			largest = fmt.Sprintf("the largest free block is a /%d", reply.LargestFreeLength)
		}
		return &urExitError{code: urExitFailed, err: fmt.Errorf(
			"the invite was refused and the other network told: no room for target %d, a /%d: %d alias addresses are free and %s. Ask for an invite with fewer or narrower targets",
			reply.RefusedIndex, reply.RefusedLength, reply.FreeAddressCount, largest)}
	}
	return fmt.Errorf("the daemon answered a status this ur does not know: %q", reply.Status)
}

// An alias's block in its network's upper half as a person reads it: the last two octets and the length.
func formatUrBridgeShareAlias(alias *sidecar.DaemonBridgeShareAlias) string {
	return fmt.Sprintf(".%d.%d/%d", alias.HostBits>>8&0xff, alias.HostBits&0xff, alias.Length)
}

// Prints a share as its approving admin is shown it before activating, to the terminal (the file's comment).
func printUrBridgeSharePreview(out io.Writer, preview *sidecar.DaemonBridgeSharePreview) {
	fmt.Fprintf(out, "share      %s\n", preview.ShareId)
	if preview.AcceptingNetworkId != nil {
		fmt.Fprintf(out, "network    %s accepted the invite\n", preview.AcceptingNetworkId)
	} else {
		fmt.Fprintf(out, "network    none yet: the invite is open\n")
	}
	for _, target := range preview.Targets {
		what := target.Prefix + ", every protocol"
		if target.Protocol != "" {
			what = target.Prefix + " " + target.Protocol + " " + strings.Join(target.Ports, ",")
		}
		alias := "no alias yet"
		if target.Alias != nil {
			alias = "alias " + formatUrBridgeShareAlias(target.Alias) + " of that network's block"
		}
		fmt.Fprintf(out, "%-10s %s on host %s, %s\n", fmt.Sprintf("target %d", target.Index), what, target.HostSidecarId, alias)
	}
	if preview.ShareKeyFingerprint != "" {
		fmt.Fprintf(out, "share key  %s\n", preview.ShareKeyFingerprint)
	}
	fmt.Fprintf(out, "targets    sha256 %s, version %d\n", preview.TargetTableSha256, preview.TargetTableVersion)
	if preview.AliasTableSha256 != "" {
		fmt.Fprintf(out, "aliases    sha256 %s, version %d\n", preview.AliasTableSha256, preview.AliasTableVersion)
	}
}

// A refusal the daemon's filer answered, as the person reads it: what was not done, and the filer's reason.
func urBridgeShareRefusal(err error, what string) error {
	var rpcError *sidecar.DaemonRpcError
	if errors.As(err, &rpcError) && rpcError.Code == sidecar.DaemonRpcFailed {
		return &urExitError{code: urExitFailed, err: fmt.Errorf("%s: %s", what, rpcError.Message)}
	}
	return err
}

// ur bridge activate: the share on the terminal, the person's yes, then the activation of exactly that preview.
func runUrBridgeActivate(ctx context.Context, cli *urCli, network string, shareIdText string, lifetimeText string) error {
	shareId, err := parseUrBridgeShareId(shareIdText)
	if err != nil {
		return err
	}
	if lifetimeText == "" {
		lifetimeText = urBridgeShareDefaultLifetime
	}
	lifetimeSeconds, known := urBridgeShareLifetimeSeconds[lifetimeText]
	if !known {
		return errors.New("--for takes 1h, 1d, 7d or 30d")
	}
	// a caller with no terminal is refused before the share is read: what it shows is the person's to see
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: ur bridge activate needs a person on a terminal: %w", errUrNoTty, err)
	}
	tty.Close()
	params := &sidecar.DaemonBridgeActivateParams{Network: network, ShareId: shareId}
	preview := &sidecar.DaemonBridgeSharePreview{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodBridgeActivate, params, true, preview); err != nil {
		return urBridgeShareRefusal(err, "the share was not read")
	}
	if preview.ShareId != shareId || preview.PreviewDigest == "" {
		return errors.New("the daemon answered another share's preview, or none")
	}
	tty, err = cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	printUrBridgeSharePreview(tty, preview)
	tty.Close()
	switch sidecar.BridgeShareAcceptStatus(preview.Status) {
	case sidecar.BridgeShareAcceptStatusActive:
	case "":
		return &urExitError{code: urExitFailed, err: errors.New("the other network has not accepted the invite yet: there is nothing to activate")}
	case sidecar.BridgeShareAcceptStatusRefusedTooLarge:
		return &urExitError{code: urExitFailed, err: fmt.Errorf(
			"the other network refused the invite: target %d, a /%d, is wider than the /17 a network keeps for aliases. There is nothing to activate: invite again with narrower targets",
			preview.RefusedIndex, preview.RefusedLength)}
	case sidecar.BridgeShareAcceptStatusRefusedNoSpace:
		return &urExitError{code: urExitFailed, err: fmt.Errorf(
			"the other network refused the invite: it had no room for target %d, a /%d, with %d alias addresses free. There is nothing to activate: invite again with fewer or narrower targets",
			preview.RefusedIndex, preview.RefusedLength, preview.FreeAddressCount)}
	default:
		return fmt.Errorf("the daemon answered a status this ur does not know: %q", preview.Status)
	}
	if preview.AcceptingNetworkId == nil {
		return errors.New("the daemon answered an active share with no accepting network")
	}
	question := fmt.Sprintf("Activate this share for %s? Network %s then reaches each target above through its alias, until then or until you end it. URnetwork's servers learn that the two networks share, which of your devices take part and until when, never what is shared. If the share key is not the one its admin reads to you, answer no.", lifetimeText, preview.AcceptingNetworkId)
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		return &urExitError{code: urExitFailed, err: errors.New("not confirmed: the share was not activated")}
	}
	params.PreviewDigest, params.LifetimeSeconds = preview.PreviewDigest, lifetimeSeconds
	reply, err := callUrBridgeFiling(ctx, cli, sidecar.DaemonMethodBridgeActivate, params, true)
	if err != nil {
		return urBridgeShareRefusal(err, "the share was not activated")
	}
	if reply.GrantId == "" {
		return errors.New("the daemon answered the activation with no grant")
	}
	cli.printf("activated  share %s for network %s, under grant %s\n", shareId, preview.AcceptingNetworkId, reply.GrantId)
	if reply.ApprovalId != nil {
		cli.printf("approval   %s\n", reply.ApprovalId)
	}
	cli.printf("Each host of this network serves the share once its next state takes the grant.\n")
	cli.printf("ur bridge end %s ends it\n", shareId)
	return nil
}

// A share's id as typed.
func parseUrBridgeShareId(text string) (sidecar.Id, error) {
	shareId, err := sidecar.ParseId(text)
	if err != nil {
		return sidecar.Id{}, errors.New("that is not a share's id: ur bridge shares lists them")
	}
	return shareId, nil
}

// One target as a person reads it: where it is, by which protocol and ports, and on which host.
func formatUrBridgeShareTarget(target *sidecar.BridgeShareListTarget) string {
	what := "an address of the other network"
	if target.Prefix.IsValid() {
		what = target.Prefix.String() + ", every protocol"
		if target.Protocol != "" {
			what = target.Prefix.String() + " " + target.Protocol
			if 0 < len(target.Ports) {
				what += " " + strings.Join(target.Ports, ",")
			}
		}
	}
	host := target.Host.String()
	if target.HostName != "" {
		host = strconv.Quote(target.HostName)
	}
	text := what + " on host " + host
	if target.Here.IsValid() {
		text += ", here at " + target.Here.String()
	}
	if target.Gone {
		text += ", served no more"
	}
	return text
}

// Another network as a person reads it: its id, and the name its own people gave it, quoted.
func formatUrBridgeShareNetwork(networkId sidecar.Id, name string) string {
	if name == "" {
		return networkId.String()
	}
	return networkId.String() + " " + strconv.Quote(name)
}

// Prints what an invite offers, to the terminal.
func printUrBridgeShareOffer(out io.Writer, offer *sidecar.BridgeShareOffer) {
	fmt.Fprintf(out, "from       network %s\n", formatUrBridgeShareNetwork(offer.SharingNetworkId, offer.SharingNetworkName))
	for _, target := range offer.Targets {
		fmt.Fprintf(out, "%-10s %s\n", fmt.Sprintf("target %d", target.Index), formatUrBridgeShareTarget(target))
	}
	fmt.Fprintf(out, "expires    %s\n", formatUrBridgeShareTime(offer.ExpiresMs))
}

func formatUrBridgeShareTime(timeMs int64) string {
	return time.UnixMilli(timeMs).UTC().Format("2006-01-02 15:04 UTC")
}

// Where a share stands, as one line and what to do next.
func formatUrBridgeShareState(share *sidecar.BridgeShareStanding) string {
	device := share.Device.String()
	if share.DeviceName != "" {
		device = strconv.Quote(share.DeviceName)
	}
	switch share.State {
	case sidecar.BridgeShareStateInvited:
		return "invited: nobody took it yet, and the code works until " + formatUrBridgeShareTime(share.InviteEndsMs)
	case sidecar.BridgeShareStateInvitedElsewhere:
		return "invited on another device, which activates it"
	case sidecar.BridgeShareStateAccepted:
		return "accepted: ur bridge activate " + share.ShareId.String() + " shows it and turns it on"
	case sidecar.BridgeShareStateRefused:
		return "refused: the other network has no room for these targets"
	case sidecar.BridgeShareStateOn:
		text := "on"
		if 0 < share.EndsMs {
			text += " until " + formatUrBridgeShareTime(share.EndsMs)
		}
		if 0 < share.DueMs {
			text += "; pauses " + formatUrBridgeShareTime(share.DueMs) + " unless " + device + " comes online"
		}
		return text
	case sidecar.BridgeShareStateUnfinished:
		return "not finished: run ur bridge accept-invite with the code again"
	case sidecar.BridgeShareStateWaiting:
		return "accepted here: waits for the other network to activate it"
	case sidecar.BridgeShareStateReady:
		return "activated: ur bridge use " + share.ShareId.String() + " lets this device use it"
	case sidecar.BridgeShareStatePaused:
		switch share.Reason {
		case string(sidecar.BridgeSharePauseOwnPlan):
			return "paused: this network's plan has no sharing with other networks"
		case string(sidecar.BridgeSharePauseOwnStanding):
			return "paused: this network may not share now"
		case string(sidecar.BridgeSharePauseOtherNetwork):
			return "paused by something in the other network"
		case sidecar.BridgeShareReasonRenewal:
			return "paused: open Sidecar on " + device + ", which renews it"
		case sidecar.BridgeShareReasonMakerLeft:
			if share.Given {
				return "paused: who turned it on is no admin of this network now"
			}
			return "paused: who accepted it is no admin of this network now"
		}
		return "paused"
	case sidecar.BridgeShareStateEnded:
		switch share.Reason {
		case sidecar.BridgeShareReasonTime:
			return "ended: its time is over"
		case sidecar.BridgeShareReasonEndedThere:
			return "ended by the other network"
		case sidecar.BridgeShareReasonEndedHere:
			storage := "the device that holds this network's storage"
			if share.StorageDeviceName != "" {
				storage = strconv.Quote(share.StorageDeviceName)
			}
			if share.NeedsPerson {
				return "ended: ur bridge end " + share.ShareId.String() + " once more when " + storage + " is online takes it off this list"
			}
			return "ended: it leaves this list when " + storage + " is online"
		case sidecar.BridgeShareReasonMakerLeft:
			return "ended: who made it left the network"
		case sidecar.BridgeShareReasonAddressesChanged:
			return "ended: this network's addresses changed"
		case sidecar.BridgeShareReasonTargetsGone:
			return "ended: its targets are gone"
		}
		return "ended"
	}
	return string(share.State)
}

// ur bridge shares: what this network gives and takes.
func runUrBridgeShares(ctx context.Context, cli *urCli, network string, asJson bool) error {
	reply := &sidecar.DaemonBridgeSharesReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodBridgeShares, &sidecar.DaemonBridgeSharesParams{Network: network}, false, reply); err != nil {
		return err
	}
	if reply.List == nil {
		return errors.New("the daemon answered no list")
	}
	if asJson {
		return printUrComputeJson(cli, reply.List)
	}
	for _, share := range reply.List.Shares {
		way := "taken from"
		if share.Given {
			way = "given to"
		}
		other := "nobody yet"
		if share.NetworkId != (sidecar.Id{}) {
			other = "network " + formatUrBridgeShareNetwork(share.NetworkId, share.NetworkName)
		}
		cli.printf("%s  %s %s\n", share.ShareId, way, other)
		cli.printf("  %s\n", formatUrBridgeShareState(share))
		for _, target := range share.Targets {
			cli.printf("  target %d  %s\n", target.Index, formatUrBridgeShareTarget(target))
		}
		if share.KeyFingerprint != "" {
			cli.printf("  share key %s\n", share.KeyFingerprint)
		}
	}
	if len(reply.List.Shares) == 0 && !reply.List.Unread {
		cli.printf("This network shares nothing with another one, and takes nothing.\n")
	}
	if reply.List.Unread {
		cli.printf("The server's list was not read: open invites and what the other network ended are missing here.\n")
	}
	if reply.List.Cut {
		cli.printf("There are more shares than this list holds.\n")
	}
	return nil
}

// ur bridge use: this device's own half of a share this network took.
func runUrBridgeUse(ctx context.Context, cli *urCli, network string, shareIdText string) error {
	shareId, err := parseUrBridgeShareId(shareIdText)
	if err != nil {
		return err
	}
	confirmed, err := confirmOnTty(cli, "Let this device reach what the other network shares? The other network can't reach this device. URnetwork's servers learn that this device uses it and until when, never what is shared.")
	if err != nil {
		return err
	}
	if !confirmed {
		return &urExitError{code: urExitFailed, err: errors.New("not confirmed: nothing changed")}
	}
	reply, err := callUrBridgeFiling(ctx, cli, sidecar.DaemonMethodBridgeUseShare, &sidecar.DaemonBridgeNetworkShareParams{Network: network, ShareId: shareId}, true)
	if err != nil {
		return urBridgeShareRefusal(err, "this device may not use the share")
	}
	if reply.GrantId == "" {
		cli.printf("This device may use the share already.\n")
		return nil
	}
	cli.printf("using      share %s on this device, under grant %s\n", shareId, reply.GrantId)
	return nil
}

// ur bridge end: ends a share from this side, or withdraws its invite.
func runUrBridgeEndShare(ctx context.Context, cli *urCli, network string, shareIdText string) error {
	shareId, err := parseUrBridgeShareId(shareIdText)
	if err != nil {
		return err
	}
	confirmed, err := confirmOnTty(cli, "End this share for both networks, at once? What runs through it stops, what was sent stays sent, and neither network can take it up again. An invite's code stops working.")
	if err != nil {
		return err
	}
	if !confirmed {
		return &urExitError{code: urExitFailed, err: errors.New("not confirmed: the share goes on")}
	}
	ended := &sidecar.BridgeShareEnded{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodBridgeEndShare, &sidecar.DaemonBridgeNetworkShareParams{Network: network, ShareId: shareId}, true, ended); err != nil {
		return urBridgeShareRefusal(err, "the share has not ended everywhere: run this again")
	}
	switch {
	case 0 < ended.AliasCount:
		cli.printf("ended      share %s, releasing its aliases (%d)\n", shareId, ended.AliasCount)
	case 0 < ended.GrantCount:
		cli.printf("ended      share %s, revoking its grants (%d)\n", shareId, ended.GrantCount)
	default:
		cli.printf("ended      share %s, which carried nothing yet\n", shareId)
	}
	if ended.Waiting {
		cli.printf("The device that holds this network's storage is offline. The share is over; it leaves the list when that device is online.\n")
	}
	return nil
}

// The share acts of a network's backend: its filer's, where the filer offers them, as sidecar.BridgeFiler does.
func (self *urBridgeBackend) shareFiler() (sidecar.DaemonBridgeShareBackend, error) {
	shares, ok := self.config.Filer.(sidecar.DaemonBridgeShareBackend)
	if !ok {
		return nil, errUrBridgeUnwired
	}
	return shares, nil
}

// sidecar.DaemonBridgeShareBackend's invite, the filer's.
func (self *urBridgeBackend) Invite(ctx context.Context, origin *sidecar.BridgeFileOrigin, request *sidecar.BridgeShareInviteRequest) (*sidecar.BridgeShareInvite, error) {
	shares, err := self.shareFiler()
	if err != nil {
		return nil, err
	}
	return shares.Invite(ctx, origin, request)
}

// sidecar.DaemonBridgeShareBackend's look, the filer's.
func (self *urBridgeBackend) LookInvite(ctx context.Context, origin *sidecar.BridgeFileOrigin, code []byte) (*sidecar.BridgeShareLook, error) {
	shares, err := self.shareFiler()
	if err != nil {
		return nil, err
	}
	return shares.LookInvite(ctx, origin, code)
}

// sidecar.DaemonBridgeShareBackend's accept, the filer's.
func (self *urBridgeBackend) AcceptInvite(ctx context.Context, origin *sidecar.BridgeFileOrigin, code []byte, shown []byte) (*sidecar.BridgeShareAccepted, error) {
	shares, err := self.shareFiler()
	if err != nil {
		return nil, err
	}
	return shares.AcceptInvite(ctx, origin, code, shown)
}

// sidecar.DaemonBridgeShareBackend's preview, the filer's.
func (self *urBridgeBackend) PreviewShare(ctx context.Context, origin *sidecar.BridgeFileOrigin, shareId sidecar.Id) (*sidecar.BridgeSharePreview, error) {
	shares, err := self.shareFiler()
	if err != nil {
		return nil, err
	}
	return shares.PreviewShare(ctx, origin, shareId)
}

// sidecar.DaemonBridgeShareBackend's activation, the filer's.
func (self *urBridgeBackend) ActivateShare(ctx context.Context, origin *sidecar.BridgeFileOrigin, preview *sidecar.BridgeSharePreview, lifetime time.Duration) (*sidecar.BridgeFiling, error) {
	shares, err := self.shareFiler()
	if err != nil {
		return nil, err
	}
	return shares.ActivateShare(ctx, origin, preview, lifetime)
}

// sidecar.DaemonBridgeShareBackend's use, the filer's.
func (self *urBridgeBackend) UseShare(ctx context.Context, origin *sidecar.BridgeFileOrigin, shareId sidecar.Id, lifetime time.Duration) (*sidecar.BridgeFiling, error) {
	shares, err := self.shareFiler()
	if err != nil {
		return nil, err
	}
	return shares.UseShare(ctx, origin, shareId, lifetime)
}

// sidecar.DaemonBridgeShareBackend's end, the filer's.
func (self *urBridgeBackend) EndShare(ctx context.Context, origin *sidecar.BridgeFileOrigin, shareId sidecar.Id) (*sidecar.BridgeShareEnded, error) {
	shares, err := self.shareFiler()
	if err != nil {
		return nil, err
	}
	return shares.EndShare(ctx, origin, shareId)
}

// sidecar.DaemonBridgeShareBackend's list, the filer's.
func (self *urBridgeBackend) ListShares(ctx context.Context) (*sidecar.BridgeShareList, error) {
	shares, err := self.shareFiler()
	if err != nil {
		return nil, err
	}
	return shares.ListShares(ctx)
}

// sidecar.DaemonBridgeShareBackend's candidates, the filer's.
func (self *urBridgeBackend) ShareCandidates(ctx context.Context) ([]*sidecar.BridgeShareCandidate, error) {
	shares, err := self.shareFiler()
	if err != nil {
		return nil, err
	}
	return shares.ShareCandidates(ctx)
}

var _ sidecar.DaemonBridgeShareBackend = (*urBridgeBackend)(nil)
