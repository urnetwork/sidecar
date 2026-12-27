// The desktop daemon's exit parts for the sidecar's egress (DESIGN-COMPUTE §22.4's Path and Address checks rows;
// FETCH-M13-01, QD-1467, QD-1478), which the daemon installs on each network's Sidecar as it starts it
// (startUrConfigFollower), and its bridge on the Sidecar again once built (newUrBridgeWire):
//
//	dialer  under a network's policy of exits, a fetch's, a calendar's or a connection's window is a link of its own
//	        to the exit the policy's selector resolves to, which only cli can build, since the root imports no device/
//	        (check/layering_test.go). Until the network's bridge is built the dialer refuses (egress_unavailable),
//	        closed; the bridge's dialer then opens each window over a device.BridgeDedicatedLink: the compute exit the
//	        bridge's compile resolved the selector to (BridgeRules.compute_exits, the device role's state in force less
//	        the denials held past it), the first by target, a fixed window of one window client to its client, minted
//	        under the Sidecar's client generation as urBridgeHost builds a route's link, in ProvideMode_Network, each
//	        window client carrying the WindowDelegation the Sidecar signs, which it signs because the compile linked the
//	        exit (QD-1478), and every contract held to the exit's client key, its local NAT dialing nothing (IC-7). The
//	        link holds while the selector still resolves to that exit at each change of what the device role enforces;
//	        once it does not, a route withdrawn, reset or out of force, its exit revoked or the policy changed, the link
//	        ends and names no exit, so the session refuses whatever it is asked next, closed. The exit's own
//	        addresses, which §22.4's check refuses under exits, come from that exit, on the link: the dialer answers
//	        them from the Sidecar's ask of the exit its link names (Sidecar.SidecarEgressExitAddresses,
//	        EXIT_ADDRESSES over the Sidecar's own client generation), the one source the egress checks a session's
//	        answers against
//	exit    this host's side of the same ask: the Sidecar's exit component (sidecar.ExitAddressesComponent), which
//	        answers a device its compile lets exit through this host with the addresses the OS lists for this host's
//	        interfaces (urExitInterfaceAddresses) and the public address api saw it come from
//
// Logs name no address and no selector (I-13).

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/connect"
	connectprotocol "github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What OpenExit answers while the network's bridge is not built, which the egress refuses as egress_unavailable.
var errUrFetchExitNoBridge = errors.New("no bridge runs for this network yet, so no link to the policy's exit opens")

// What OpenExit answers while the policy's selector resolves to no exit the device role holds in force, which the
// egress refuses as egress_unavailable.
var errUrFetchExitUnresolved = errors.New("the policy's exit resolves to no exit route in force here")

// A local NAT's every dial on an exit link answers it: nothing of the window leaves from the device's own stack.
var errUrFetchExitNoLocalRoute = errors.New("an exit link takes no route from the device's own stack")

// The daemon's sidecar.SidecarEgressExitDialer over one network's Sidecar (the file's dialer row). Safe for concurrent
// use.
type urFetchExitDialer struct {
	running *sidecar.Sidecar
	// the network's bridge's exit links, nil until the bridge is built
	links *urFetchExitLinks
}

var _ sidecar.SidecarEgressExitDialer = (*urFetchExitDialer)(nil)

// A link to the exit selector resolves to, over the network's bridge (the file's dialer row); refused while no bridge
// is built and while the selector resolves to no exit in force.
func (self *urFetchExitDialer) OpenExit(ctx context.Context, selector string, receive connect.ReceivePacketFunction) (sidecar.SidecarEgressLink, error) {
	if self.links == nil {
		return nil, errUrFetchExitNoBridge
	}
	return self.links.open(ctx, selector, receive)
}

// The own addresses of the exit link names, as that exit answered them on the link: the Sidecar's ask of it.
func (self *urFetchExitDialer) ExitAddresses(ctx context.Context, link sidecar.SidecarEgressLink) ([]netip.Addr, bool) {
	return self.running.SidecarEgressExitAddresses(ctx, link)
}

// What a network's bridge opens exit links over: the device role, whose state in force names the compute exits and
// whose decision names the network and sidecar the window clients sign as.
type urFetchExitLinkSource interface {
	// The links of selector's compute exit that stand now, by target (device.Bridge.ComputeExitLinks).
	ComputeExitLinks(selector string) []*bridge.BridgeRuleLink
	// Calls callback after each change of what the device role enforces; the returned function removes it.
	AddChangeCallback(callback func()) func()
	Decision() device.PostureDecision
}

// The exit links of one network's bridge (the file's dialer row). Safe for concurrent use.
type urFetchExitLinks struct {
	// the bridge's: every link ends with it
	ctx    context.Context
	source urFetchExitLinkSource
	// Read a recently synced models key on the next compile, if one is installed.
	refreshModelExits func()
	// the bridge's host: the client generation its window clients mint under
	host *urBridgeHost
	// the bridge's link settings, whose LinkSign and LinkTargetKey are the Sidecar's signer and api
	settings *device.BridgeSettings
	log      sidecar.Logger
	// stands in for each link's host in tests; nil is urFetchExitHost over host
	newHost func(receive connect.ReceivePacketFunction) device.BridgeHost
}

// The exit links over a wire's device role and host.
func newUrFetchExitLinks(wire *urBridgeWire) *urFetchExitLinks {
	log := wire.args.Log
	if log == nil {
		log = sidecar.NewNoopLogger()
	}
	return &urFetchExitLinks{ctx: wire.host.ctx, source: wire.bridge, refreshModelExits: wire.component.RefreshModelExits, host: wire.host, settings: wire.host.settings, log: log}
}

// Opens a link to the exit selector resolves to, the first by target, its replies to receive. Returns at once: the
// link names its exit from the start, and its first window client is minted on a goroutine of its own.
func (self *urFetchExitLinks) open(ctx context.Context, selector string, receive connect.ReceivePacketFunction) (sidecar.SidecarEgressLink, error) {
	links := self.source.ComputeExitLinks(selector)
	if len(links) == 0 {
		if strings.HasPrefix(selector, "sidecar:") && self.refreshModelExits != nil {
			self.refreshModelExits()
		}
		return nil, errUrFetchExitUnresolved
	}
	if name, named := strings.CutPrefix(selector, "sidecar:"); named {
		// the exit that it names, which an enclave's exits may stand beside
		sidecarId, err := sidecar.ParseId(name)
		links = slices.DeleteFunc(slices.Clone(links), func(link *bridge.BridgeRuleLink) bool {
			return err != nil || !bytes.Equal(link.GetTargetSidecarId(), sidecarId.Bytes())
		})
		if len(links) != 1 {
			return nil, errUrFetchExitUnresolved
		}
	}
	target, ok := device.BridgeComputeExitTarget(links[0])
	if !ok {
		return nil, fmt.Errorf("%w: a link the rules do not hold whole", errUrFetchExitUnresolved)
	}
	decision := self.source.Decision()
	source := self.host.sourcePath()
	if len(decision.NetworkId) == 0 || len(decision.SidecarId) == 0 || source == (connect.TransferPath{}) {
		return nil, fmt.Errorf("%w: no identity or client generation to sign and mint under", errUrFetchExitUnresolved)
	}
	linkCtx, cancel := context.WithCancel(ctx)
	stopWithBridge := context.AfterFunc(self.ctx, cancel)
	var host device.BridgeHost = &urFetchExitHost{host: self.host, receive: receive}
	if self.newHost != nil {
		host = self.newHost(receive)
	}
	dedicated, err := device.NewBridgeDedicatedLink(linkCtx, host, self.settings, decision.NetworkId, decision.SidecarId, target)
	if err != nil {
		stopWithBridge()
		cancel()
		return nil, err
	}
	link := &urFetchExitLink{
		selector:       selector,
		target:         target,
		source:         source,
		dedicated:      dedicated,
		ctx:            linkCtx,
		cancel:         cancel,
		stopWithBridge: stopWithBridge,
		exit:           connect.NewMonitorValue(urFetchExitState{clientId: sidecar.Id(target.ClientId), known: true}),
		wake:           make(chan struct{}, 1),
		watchDone:      make(chan struct{}),
		log:            self.log,
	}
	// the route's end: at each change of what the device role enforces, the selector must still resolve to this exit
	link.removeChange = self.source.AddChangeCallback(link.wakeWatch)
	go link.watch(self.source)
	// a change between the read above and the callback's adding is read once more
	link.wakeWatch()
	return link, nil
}

// What an exit link knows of its exit: its client, known from the start, and none once its route ended.
type urFetchExitState struct {
	clientId sidecar.Id
	known    bool
}

// One exit link (the file's dialer row).
type urFetchExitLink struct {
	selector       string
	target         device.BridgeLinkTarget
	source         connect.TransferPath
	dedicated      *device.BridgeDedicatedLink
	ctx            context.Context
	cancel         context.CancelFunc
	stopWithBridge func() bool
	exit           *connect.MonitorValue[urFetchExitState]
	// wakes watch, never blocking
	wake         chan struct{}
	watchDone    chan struct{}
	removeChange func()
	log          sidecar.Logger

	closeOnce sync.Once
}

var _ sidecar.SidecarEgressLink = (*urFetchExitLink)(nil)

// Wakes watch, never blocking: the device role's change callback.
func (self *urFetchExitLink) wakeWatch() {
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// Holds the link to the selector's exit: at each wake, the device role's compute exits of the selector must still
// name this target, else the link ends, naming no exit, and its client closes. Ends with the link, or the bridge, and
// then names no exit either.
func (self *urFetchExitLink) watch(source urFetchExitLinkSource) {
	defer close(self.watchDone)
	for {
		select {
		case <-self.ctx.Done():
			self.exit.Set(urFetchExitState{known: true})
			return
		case <-self.wake:
		}
		stands := false
		for _, link := range source.ComputeExitLinks(self.selector) {
			if target, ok := device.BridgeComputeExitTarget(link); ok && target == self.target {
				stands = true
			}
		}
		if !stands {
			if self.log.V(1).Enabled() {
				self.log.Infof("[fetch]an exit link's route ended, so its window names no exit")
			}
			self.exit.Set(urFetchExitState{known: true})
			self.dedicated.Close()
			return
		}
	}
}

// See sidecar.SidecarEgressLink: the sidecar's own client of the generation the link opened under.
func (self *urFetchExitLink) Source() connect.TransferPath {
	return self.source
}

// See sidecar.SidecarEgressLink: a same-network link's mode.
func (self *urFetchExitLink) ProvideMode() connectprotocol.ProvideMode {
	return connectprotocol.ProvideMode_Network
}

// See sidecar.SidecarEgressLink: the dedicated link's client, which takes the packet on success only; refused, the
// packet the caller's, while the link builds, waits out a failure or has ended.
func (self *urFetchExitLink) SendPacket(source connect.TransferPath, provideMode connectprotocol.ProvideMode, packet []byte, timeout time.Duration) bool {
	if self.exit.Value().clientId == (sidecar.Id{}) {
		return false
	}
	client := self.dedicated.Client()
	if client == nil {
		return false
	}
	return client.SendPacket(source, provideMode, packet, timeout)
}

// See sidecar.SidecarEgressLink: the exit's client from the start, no exit once its route ended, and no country.
func (self *urFetchExitLink) Exit() (sidecar.Id, string, bool, <-chan struct{}) {
	state, changed := self.exit.Get()
	return state.clientId, "", state.known, changed
}

// See sidecar.SidecarEgressLink: the watch and the dedicated link, joined.
func (self *urFetchExitLink) Close() {
	self.closeOnce.Do(func() {
		self.removeChange()
		self.cancel()
		<-self.watchDone
		self.stopWithBridge()
		self.dedicated.Close()
	})
}

// The device.BridgeHost of one exit link: the bridge's host's build, its replies to the window and its local NAT
// dialing nothing.
type urFetchExitHost struct {
	host    *urBridgeHost
	receive connect.ReceivePacketFunction
}

var _ device.BridgeHost = (*urFetchExitHost)(nil)

// See device.BridgeHost: a same-network link alone, never a share link.
func (self *urFetchExitHost) NewBridgeLink(ctx context.Context, target connect.Id, subject connect.Id, shareAliases []netip.Prefix,
	sign func(windowClientId connect.Id, windowClientPublicKey []byte, notAfter time.Time) ([]byte, error),
) (connect.UserNatClient, error) {
	if shareAliases != nil {
		return nil, fmt.Errorf("%w: an exit link over a share", errUrBridgeHostRefused)
	}
	return self.host.buildLink(ctx, target, nil, sign, self.receive, urFetchExitLinkTune)
}

// An exit link's multi client settings, the bridge links' own but for a local NAT whose every dial fails, so no packet
// of the window leaves from the device's own stack, whatever route a policy override would give it (IC-7).
func urFetchExitLinkTune(settings *connect.MultiClientSettings) {
	settings.LocalDialContextSettings = &connect.DialContextSettings{
		DialContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
			return nil, errUrFetchExitNoLocalRoute
		},
	}
}

// Every address the OS lists for this host's interfaces, each unmapped, which the exit component holds to the answer's
// rule: it leaves out the ones no build judges public and stops at the wire's bound.
func urExitInterfaceAddresses() ([]netip.Addr, error) {
	listed, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	addrs := make([]netip.Addr, 0, len(listed))
	for _, listedAddr := range listed {
		var ip net.IP
		switch typed := listedAddr.(type) {
		case *net.IPNet:
			ip = typed.IP
		case *net.IPAddr:
			ip = typed.IP
		default:
			continue
		}
		if addr, ok := netip.AddrFromSlice(ip); ok {
			addrs = append(addrs, addr.Unmap())
		}
	}
	return addrs, nil
}

// Installs the daemon's exit parts on running, which keeps them for its life: the dialer its egress opens exits by,
// refusing until the network's bridge installs its own (installUrFetchExitLinks), and the exit component that answers
// this host's own addresses (the file's rows). A Sidecar whose build has neither logs why and goes on.
func installUrFetchExits(running *sidecar.Sidecar, log sidecar.Logger) {
	if _, err := running.InstallSidecarEgressExitDialer(&urFetchExitDialer{running: running}); err != nil && log.V(1).Enabled() {
		log.Infof("[ur]a network's egress takes no exit dialer: %s", err)
	}
	component, err := running.NewExitAddressesComponent(&sidecar.ExitAddressesArgs{InterfaceAddresses: urExitInterfaceAddresses})
	if err == nil {
		// the Sidecar owns the component and closes it at its removal or the daemon's end
		if _, err = running.AddComponent(component); err != nil {
			component.Close()
		}
	}
	if err != nil && !errors.Is(err, sidecar.ErrSidecarClosed) {
		log.Warningf("[ur]this host answers no device its own addresses as an exit: %s", err)
	}
}

// Installs, in place of the one before, the dialer whose exits open over links, the network's bridge's; the answer
// removes it, leaving the egress no dialer, so exits is refused again. Nil, logged, where running's build has no egress.
func installUrFetchExitLinks(running *sidecar.Sidecar, links *urFetchExitLinks, log sidecar.Logger) func() {
	remove, err := running.InstallSidecarEgressExitDialer(&urFetchExitDialer{running: running, links: links})
	if err != nil {
		if log != nil && log.V(1).Enabled() {
			log.Infof("[ur]a network's egress takes no exit links: %s", err)
		}
		return nil
	}
	return remove
}
