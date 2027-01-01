// ur tun (§17.11; BRIDGE-M4-18): the OS tun ur-<instance> for one network's bridge, which lives in the daemon, as a
// socket does, so each command returns once the daemon holds what it asked for, and the daemon stays up while its
// bridge is on (the bridge component is an active one, §5.8).
//
//	ur tun [--network=<name>] [--default-egress=on|off] [--route-local=on|off]
//	                                          brings the tun up over the network's bridge: the block and the granted
//	                                          prefixes, and the host's default route where the plan for default
//	                                          traffic takes it (tun_default.go; QD-1052): with default egress on and a
//	                                          destination, the network's exits under the egress mode exits, IPv6's
//	                                          beside IPv4's though no exit carries IPv6, which goes nowhere, refused
//	                                          at once (QD-881, QD-970); or with no destination and route local
//	                                          traffic off, refused; the daemon's own transport kept off it by
//	                                          connect's egress mark (QD-800). Either choice, given, is the network's
//	                                          from then on, kept by the daemon and planned again at once on a tun
//	                                          already up, with no restart; it yields to an app's bridge
//	ur tun down                               ends it, removing its routes
//	ur tun helper [install | remove]          the root helper that opens the tun for a daemon that runs as the person
//	                                          (cmd_tun_helper.go); ur tun offers it where it is missing
//	ur tun ip [<ip> | auto] [--network=<name>]
//	                                          shows this host's overlay address and the block, or claims an address in
//	                                          the block's lower /17, which BridgeFiler.ClaimAddress files for a
//	                                          person alone, never for a process under a harness; auto takes a
//	                                          free one that the filer draws. ur asks first, since web pages may see
//	                                          the address (§22.9's browsers check fails for Chromium; owner decision
//	                                          1616), and nothing claims one by itself
//	                                          (BridgeComponentSettings.AutoAddressEnabled)
//	ur tun ip (<ip> | auto) --device=<device> [--network=<name>]
//	                                          an admin's assignment of another device's address (§17.4's Assignment),
//	                                          which BridgeFiler.AssignAddress files on a yes on /dev/tty; for a
//	                                          Team's device that stays off after its first role changed, its move
//	                                          (§17.4's Move). auto draws one, in the range of the device's first role
//	                                          where it has one, and waits for no check (§17's risks, QD-424)
//
// down is a reading: §17.11 names no spelling for ending the tun, and the daemon holds it until something ends it.
// Readable addresses and prefixes reach the person's terminal only; the daemon's logs name the network's id alone
// (I-13).

package cli

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The tun's control methods.
const (
	urMethodTunUp   = "tun.up"
	urMethodTunDown = "tun.down"
	urMethodTunIp   = "tun.ip"
	// another device's address, an admin's; Confirm
	urMethodTunIpAssign = "tun.ip.assign"
)

// What ur tun ip takes for an address the daemon picks.
const urTunIpAuto = "auto"

// A claim nobody confirmed: an address is a person's to choose, never an agent's (§17.4).
var errUrTunIpPerson = errors.New("claiming an address takes your own ur tun ip command")

// ur tun ip <ip> from under a harness, whose host is addressed by its approved first map alone (rule 3).
var errUrTunIpHarness = fmt.Errorf("%w: an agent's host gets its address with its first approved map", sidecar.ErrSidecarActMode)

// ur tun ip --device from under a harness: an admin's act, which a person confirms.
var errUrTunIpAssignHarness = fmt.Errorf("%w: another device's address is a person's to assign", sidecar.ErrSidecarActMode)

// Said with every claim, and asked about before one with auto (owner decision 1616). §22.9's browsers check, run on
// 2026-12-27 with Chromium 149 on Linux, found that a page's WebRTC lists the address of every interface that is up, a
// tun's too.
const urTunIpSeen = "web pages that you open on this computer may see this address"

func init() {
	registerUrCommand(&urCommand{
		name: "tun",
		usage: strings.Join([]string{
			"  ur tun [--network=<name>] [--default-egress=<on_off>] [--route-local=<on_off>]",
			"  ur tun down",
			"  ur tun helper",
			"  ur tun helper install [--for=<account>] [--yes] [--dry-run]",
			"  ur tun helper remove [--for=<account>] [--yes] [--dry-run]",
			"  ur tun ip [<ip> | auto] [--device=<device>] [--network=<name>]",
		}, "\n"),
		summary: "carry the network's private addresses through an OS tun (Linux, macOS, Windows)",
		run:     runUrTun,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urTunMethods)
}

// tun.up's and tun.ip's params: the network argument; ur tun ip's address, "auto", or empty to show; and tun.up's
// choices for default traffic, on, off, or empty to leave one as it is (tun_default.go).
type urTunParams struct {
	Network       string `json:"network,omitempty"`
	Address       string `json:"address,omitempty"`
	DefaultEgress string `json:"default_egress,omitempty"`
	RouteLocal    string `json:"route_local,omitempty"`
}

// The change of the network's choices params ask for.
func (self *urTunParams) choiceChange() (*urTunChoiceChange, error) {
	defaultEgress, err := parseUrTunChoice(self.DefaultEgress)
	if err != nil {
		return nil, fmt.Errorf("default egress: %w", err)
	}
	routeLocal, err := parseUrTunChoice(self.RouteLocal)
	if err != nil {
		return nil, fmt.Errorf("route local traffic: %w", err)
	}
	return &urTunChoiceChange{DefaultEgress: defaultEgress, RouteLocal: routeLocal}, nil
}

// tun.down's reply.
type urTunDownReply struct {
	// Whether a tun was up.
	Down bool `json:"down"`
}

// tun.ip's reply: the network's block and this host's overlay addresses. Nothing secret.
type urTunIpReply struct {
	NetworkId     sidecar.Id `json:"network_id"`
	Block         string     `json:"block,omitempty"`
	PreviousBlock string     `json:"previous_block,omitempty"`
	Addresses     []string   `json:"addresses,omitempty"`
	// The address claimed, for a claim.
	Claimed string `json:"claimed,omitempty"`
}

// tun.ip.assign's params: another device of the network, by its private name, its address or its sidecar's id, and its
// address, or "auto".
type urTunIpAssignParams struct {
	Network string `json:"network,omitempty"`
	Device  string `json:"device"`
	Address string `json:"address"`
}

// tun.ip.assign's reply: the address the log then holds for the device.
type urTunIpAssignReply struct {
	SidecarId sidecar.Id `json:"sidecar_id"`
	Address   string     `json:"address"`
}

// What assigns another device's address, the network's filer.
type urTunAssigner interface {
	AssignAddress(ctx context.Context, origin *sidecar.BridgeFileOrigin, sidecarId sidecar.Id, address netip.Addr) (*sidecar.BridgeFiling, error)
}

// The tun's methods over a target that hosts its networks.
func urTunMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	network, ok := target.(*urDaemonNetwork)
	if !ok || network.bridges == nil {
		return nil
	}
	return append(urTunDaemonMethods(network.bridges), network.shownTunnel().method())
}

// The tun's methods over bridges.
func urTunDaemonMethods(bridges *urBridgeDaemon) []*sidecar.DaemonMethod {
	return []*sidecar.DaemonMethod{
		{
			Name:    urMethodTunUp,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urTunParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, errors.New("tun.up takes a network and its choices for default traffic")
				}
				change, err := params.choiceChange()
				if err != nil {
					return nil, err
				}
				return bridges.tunUp(call.NetworkId, call.Sidecar, change)
			},
		},
		{
			Name:    urMethodTunDown,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				return &urTunDownReply{Down: bridges.tunDown()}, nil
			},
		},
		{
			Name:    urMethodTunIp,
			Network: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urTunParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, errors.New("tun.ip takes an address, auto, or none")
				}
				// showing asks nothing; an agent's confirmation counts for nothing here (daemon_method_rules.go)
				if params.Address != "" && !call.Confirmed {
					return nil, errUrTunIpPerson
				}
				if params.Address != "" && urTunUnderHarness(ctx, call) {
					return nil, errUrTunIpHarness
				}
				return urTunIp(ctx, bridges, call.NetworkId, call.Sidecar, params.Address)
			},
		},
		{
			Name:    urMethodTunIpAssign,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urTunIpAssignParams{}
				if err := decodeUrParams(call, params); err != nil || params.Device == "" || params.Address == "" {
					return nil, errors.New("tun.ip.assign takes a device, and an address or auto")
				}
				if urTunUnderHarness(ctx, call) {
					return nil, errUrTunIpAssignHarness
				}
				return urTunIpAssign(ctx, bridges, call.NetworkId, call.Sidecar, params)
			},
		},
	}
}

// Whether call comes from an MCP session, a hook or a process under a harness, true where nothing can tell. A variable
// so a test's call, which has no process, may say.
var urTunUnderHarness = func(ctx context.Context, call *sidecar.DaemonCall) bool {
	if call.Hello == nil || call.Hello.Mode == sidecar.DaemonModeMcp || call.Hello.Mode == sidecar.DaemonModeHook {
		return true
	}
	pid := urCallPid(call)
	return call.Sidecar == nil || pid <= 0 || call.Sidecar.HarnessAncestor(ctx, pid)
}

// Shows the network's block and this host's overlay addresses, or claims address, or with "auto" a free one that the
// network's filer draws. A claim is the person's, confirmed. A named one is checked against the block first: in its lower
// /17, outside <block>.0.0/24, never x.y.z.0 or x.y.z.255 (§17.4); the filer checks it against the log and files it.
func urTunIp(ctx context.Context, bridges *urBridgeDaemon, networkId sidecar.Id, running *sidecar.Sidecar, address string) (*urTunIpReply, error) {
	network, err := bridges.bridgeNetwork(networkId, running)
	if err != nil {
		return nil, err
	}
	status := network.bridge.Status()
	reply := &urTunIpReply{NetworkId: networkId}
	if status.Block.IsValid() {
		reply.Block = status.Block.String()
	}
	if status.PreviousBlock.IsValid() {
		reply.PreviousBlock = status.PreviousBlock.String()
	}
	for _, held := range status.Addresses {
		reply.Addresses = append(reply.Addresses, held.String())
	}
	switch address {
	case "":
		return reply, nil
	case urTunIpAuto:
		// none is named, so the filer draws one from the log (AllocateBridgeAddress)
		return urTunClaim(ctx, network, running, netip.Addr{}, reply)
	}
	claimed, err := urTunChosen(status.Block, address)
	if err != nil {
		return nil, err
	}
	return urTunClaim(ctx, network, running, claimed, reply)
}

// address as a person chose it, one §17.4 allows in block. A bridge that was built a moment ago may not have read the
// network's block yet: the filer reads it from the log, makes each of these checks itself, and refuses where the network
// has no block.
func urTunChosen(block netip.Prefix, address string) (netip.Addr, error) {
	chosen, err := netip.ParseAddr(address)
	if err != nil || !chosen.Is4() {
		return netip.Addr{}, errors.New("ur tun ip takes an IPv4 address, or auto")
	}
	if !block.IsValid() {
		return chosen, nil
	}
	return chosen, urTunCheckClaim(block, chosen)
}

// Files another device's address as an admin's assignment, on the confirmation the method's call carries: the address
// params name, checked against the block first as a claim's is, or for auto the filer's draw, in the range of the
// device's first role where it has one. The filer refuses a device that is no admin's, one that is not admitted, this
// host's own, and one that holds an address where it belongs.
func urTunIpAssign(ctx context.Context, bridges *urBridgeDaemon, networkId sidecar.Id, running *sidecar.Sidecar, params *urTunIpAssignParams) (*urTunIpAssignReply, error) {
	network, err := bridges.bridgeNetwork(networkId, running)
	if err != nil {
		return nil, err
	}
	address := netip.Addr{}
	if params.Address != urTunIpAuto {
		if address, err = urTunChosen(network.bridge.Status().Block, params.Address); err != nil {
			return nil, err
		}
	}
	config, err := urBridgeConfigOf(ctx, network, running)
	if err != nil {
		return nil, err
	}
	assigner, ok := config.Filer.(urTunAssigner)
	if !ok {
		return nil, errUrBridgeUnwired
	}
	sidecarId, err := config.resolveSidecar(ctx, params.Device)
	if err != nil {
		return nil, err
	}
	filing, err := assigner.AssignAddress(ctx, &sidecar.BridgeFileOrigin{Act: sidecar.SidecarActConfirmed}, sidecarId, address)
	if err != nil {
		return nil, err
	}
	return &urTunIpAssignReply{SidecarId: sidecarId, Address: filing.Address.String()}, nil
}

// Files the claim with the network's filer, at address or, invalid, at the allocator's draw, and puts the address the
// log then holds in reply.
func urTunClaim(ctx context.Context, network *urBridgeNetwork, running *sidecar.Sidecar, address netip.Addr, reply *urTunIpReply) (*urTunIpReply, error) {
	config, err := urBridgeConfigOf(ctx, network, running)
	if err != nil {
		return nil, err
	}
	claimer, ok := config.Filer.(urListenersClaimer)
	if !ok {
		return nil, errUrBridgeUnwired
	}
	filing, err := claimer.ClaimAddress(ctx, &sidecar.BridgeFileOrigin{Act: sidecar.SidecarActConfirmed}, address)
	if err != nil {
		return nil, err
	}
	reply.Claimed = filing.Address.String()
	return reply, nil
}

// §17.4's shape of a chosen address: in block's lower /17, outside <block>.0.0/24, and never x.y.z.0 or x.y.z.255.
func urTunCheckClaim(block netip.Prefix, address netip.Addr) error {
	block = block.Masked()
	octets := block.Addr().As4()
	lower := netip.PrefixFrom(block.Addr(), block.Bits()+1)
	services := netip.PrefixFrom(netip.AddrFrom4([4]byte{octets[0], octets[1], 0, 0}), 24)
	addressOctets := address.As4()
	switch {
	case !block.Contains(address):
		return fmt.Errorf("%s is not in the network's block %s", address, block)
	case !lower.Contains(address):
		return fmt.Errorf("a chosen address lies in the block's lower half, %s", lower)
	case services.Contains(address):
		return fmt.Errorf("%s holds the network's services: choose another", services)
	case addressOctets[3] == 0 || addressOctets[3] == 255:
		return errors.New("an address never ends in .0 or .255")
	}
	return nil
}

func runUrTun(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network, _ := options.String("--network")
	switch {
	case options["down"] == true:
		return runUrTunDown(ctx, cli)
	case options["helper"] == true:
		return runUrTunHelper(ctx, cli, options)
	case options["ip"] == true:
		address, _ := options.String("<ip>")
		if urOptionBool(options, urTunIpAuto) {
			address = urTunIpAuto
		}
		// one given with no value, as an unset shell variable leaves it, still means another device: never this host's claim
		if device, err := options.String("--device"); err == nil {
			return runUrTunIpAssign(ctx, cli, &urTunIpAssignParams{Network: network, Device: device, Address: address})
		}
		return runUrTunIp(ctx, cli, network, address)
	}
	defaultEgress, _ := options.String("--default-egress")
	routeLocal, _ := options.String("--route-local")
	params := &urTunParams{Network: network, DefaultEgress: defaultEgress, RouteLocal: routeLocal}
	// a choice that is neither on nor off is refused here, before any daemon is reached
	if _, err := params.choiceChange(); err != nil {
		return err
	}
	return runUrTunUp(ctx, cli, params)
}

// Asks the daemon to bring the tun up, with the choices params name, and prints what it carries.
func runUrTunUp(ctx context.Context, cli *urCli, params *urTunParams) error {
	// the daemon is this binary on this host, so a platform with no tun refuses before one is spawned
	if urTunPlatform == nil {
		return errUrTunPlatform
	}
	status := &urTunStatus{}
	err := cli.callDaemon(ctx, urMethodTunUp, params, true, status)
	if err != nil {
		if again, err := offerUrTunHelper(ctx, cli, err); !again {
			return err
		}
		err = cli.callDaemon(ctx, urMethodTunUp, params, true, status)
	}
	if err != nil {
		return err
	}
	printUrTunStatus(cli, status)
	return nil
}

// Asks the daemon to end the tun.
func runUrTunDown(ctx context.Context, cli *urCli) error {
	reply := &urTunDownReply{}
	if err := cli.callDaemon(ctx, urMethodTunDown, nil, true, reply); err != nil {
		return err
	}
	if reply.Down {
		cli.printf("ur tun: down, its routes removed\n")
	} else {
		cli.printf("ur tun: was not up\n")
	}
	return nil
}

// Shows or claims this host's overlay address.
func runUrTunIp(ctx context.Context, cli *urCli, network string, address string) error {
	reply := &urTunIpReply{}
	if address == urTunIpAuto {
		// before the claim: the check that keeps ur from claiming one by itself found that pages see it (§22.9)
		confirmed, err := confirmOnTty(cli, "Web pages that you open on this computer may see this address. Claim one?")
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("nothing changed\n")
			return nil
		}
	}
	// a claim is the person's own act, which typing the address confirms; showing needs none
	if err := cli.callDaemon(ctx, urMethodTunIp, &urTunParams{Network: network, Address: address}, address != "", reply); err != nil {
		return err
	}
	if reply.Block == "" {
		cli.printf("block      none yet: the network's next config head gets one\n")
	} else {
		cli.printf("block      %s\n", reply.Block)
	}
	if reply.PreviousBlock != "" {
		cli.printf("draining   %s\n", reply.PreviousBlock)
	}
	switch {
	case reply.Claimed != "":
		cli.printf("claimed    %s\n", reply.Claimed)
		cli.printf("           %s\n", urTunIpSeen)
	case len(reply.Addresses) == 0:
		cli.printf("address    none: ur tun ip auto claims a free one\n")
	default:
		cli.printf("address    %s\n", strings.Join(reply.Addresses, ", "))
	}
	return nil
}

// Asks at the terminal, then has the daemon assign another device's address.
func runUrTunIpAssign(ctx context.Context, cli *urCli, params *urTunIpAssignParams) error {
	question := fmt.Sprintf("Give %s the address %s?", params.Device, params.Address)
	switch {
	case strings.TrimSpace(params.Device) == "":
		return errors.New("ur tun ip --device names no device: give its private name, its address or its id")
	case params.Address == "":
		return errors.New("ur tun ip --device takes the device's new address, or auto")
	case params.Address == urTunIpAuto:
		question = fmt.Sprintf("Give %s an address, in the range of its first role where it has one?", params.Device)
	default:
		if address, err := netip.ParseAddr(params.Address); err != nil || !address.Is4() {
			return errors.New("ur tun ip takes an IPv4 address, or auto")
		}
	}
	confirmed, err := confirmOnTty(cli, question+" Where it moves from another, connections open to that one end.")
	if err != nil {
		return err
	}
	if !confirmed {
		return &urExitError{code: urExitFailed, err: errors.New("not confirmed: the device's address stays as it is")}
	}
	reply := &urTunIpAssignReply{}
	if err := cli.callDaemon(ctx, urMethodTunIpAssign, params, true, reply); err != nil {
		return err
	}
	cli.printf("device     %s\n", params.Device)
	cli.printf("assigned   %s\n", reply.Address)
	return nil
}

// Prints what the tun carries, for the person.
func printUrTunStatus(cli *urCli, status *urTunStatus) {
	cli.printf("ur tun: %s carries network %s (%s)\n", status.Device, status.NetworkId, status.State)
	for _, wait := range status.Waits {
		switch wait {
		case "state":
			cli.printf("  waiting    for the network's verified bridge state: nothing private routes until then\n")
		default:
			cli.printf("  waiting    for %s\n", wait)
		}
	}
	if status.Block != "" {
		cli.printf("  block      %s\n", status.Block)
	}
	if status.PreviousBlock != "" {
		cli.printf("  draining   %s\n", status.PreviousBlock)
	}
	for _, withheld := range status.Withheld {
		cli.printf("  shared     %s is network %s's on this device too, which joined it first and alone routes it here: "+
			"this network's hosts there are not reached until an admin of either cycles one (ur bridge block cycle)\n",
			withheld.Block, withheld.OwnerNetworkId)
	}
	if len(status.Addresses) == 0 {
		cli.printf("  address    none: ur tun ip auto claims a free one\n")
	} else {
		cli.printf("  address    %s\n", strings.Join(status.Addresses, ", "))
	}
	cli.printf("  routes     %d\n", len(status.Routes))
	for _, route := range status.Routes {
		cli.printf("             %s\n", route)
	}
	if 0 < status.RouteConflictCount {
		cli.printf("  conflicts  %d routes another interface holds, whole or in part, left to it\n", status.RouteConflictCount)
	}
	switch {
	case status.Resolver == "":
	case status.ResolverStep == "":
		cli.printf("  names      %s through %s\n", strings.Join(status.Zones, ", "), status.Resolver)
	default:
		cli.printf("  names      not set on this host's resolver; %s\n", status.ResolverStep)
	}
	// §17.5's translator, which gives the instances discovery finds an IPv6 address (owner decision 778)
	switch {
	case status.Translator != "":
		cli.printf("  ipv6       discovered instances at %s, this host at %s\n", status.Translator, status.TranslatorAddress)
	case status.TranslatorError != "":
		cli.printf("  ipv6       discovered instances take no IPv6 address: %s\n", status.TranslatorError)
	}
	cli.printf("  egress     %s\n", status.EgressMode)
	printUrTunDefault(cli, status)
	if status.SyncError != "" {
		cli.printf("  error      %s, tried again\n", status.SyncError)
	}
}

// Prints the network's choices for default traffic and what the tun does with it (tun_default.go; QD-1052).
func printUrTunDefault(cli *urCli, status *urTunStatus) {
	cli.printf("  choices    default egress %s, route local traffic %s\n", urTunChoiceName(status.DefaultEgressChosen),
		urTunChoiceName(status.RouteLocal))
	if status.DefaultEgressRequired {
		// the lock (QD-1053): the network holds default egress on, whatever the choice above
		cli.printf("  required   default egress stays on: network %s requires it of its devices, and ur tun "+
			"--default-egress=off waits for its admin, owner or sponsor to lift that\n", status.NetworkId)
	}
	for _, note := range status.Notes {
		cli.printf("  note       %s\n", note)
	}
	exits := status.EgressMode == urTunEgressModeName(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS)
	label := "default"
	if exits {
		label = "exits"
	}
	// why a destination is missing, in the egress mode's words
	missing := "the client has no egress destination"
	switch status.EgressMode {
	case urTunEgressModeName(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS):
		missing = "no exit the network names is usable now"
	case urTunEgressModeName(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE):
		missing = "the egress mode none sends nothing out"
	}
	switch {
	case status.DefaultRoute && status.DefaultTraffic == urTunDefaultTrafficRefused:
		cli.printf("  %-10s the default route rides ur tun, which refuses it: %s, and route local traffic is off; the "+
			"daemon's own transport keeps today's route\n", label, missing)
	case status.DefaultRoute && exits:
		cli.printf("  exits      the default route rides ur tun to the network's exits, and the daemon's own transport " +
			"keeps today's route; IPv6 goes nowhere, since no exit carries it: ur tun refuses it at once, and the host " +
			"falls back to IPv4\n")
	case status.DefaultRoute:
		cli.printf("  default    the default route rides ur tun to the client's egress destination, and the daemon's own " +
			"transport keeps today's route\n")
	case status.ExitsHeld && status.ExitsHeldReason != "":
		cli.printf("  %-10s held: %s; other traffic keeps today's route, and ur tun tries again\n", label, status.ExitsHeldReason)
	case status.ExitsHeld:
		cli.printf("  %-10s held: other traffic keeps today's route, and ur tun tries again\n", label)
	case status.DefaultTraffic == urTunDefaultTrafficLocal:
		cli.printf("  %-10s default traffic keeps this host's own routes: %s, and route local traffic is on\n", label, missing)
	case status.DefaultTraffic == urTunDefaultTrafficOff:
		cli.printf("  %-10s default traffic keeps this host's own routes, since default egress is off\n", label)
	}
}
