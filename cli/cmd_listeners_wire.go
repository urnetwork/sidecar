// The daemon's wiring of the listeners (DESIGN-COMPUTE §26.5-§26.8; LSTN-M13-13): each hosted network's listeners
// component, which its Sidecar's registration built, bound beside the network's bridge (startUrListeners, one call from
// the bridge build, daemon_config.go) over the device role's seams the root cannot import (D-SDK-20):
//
//	tables    the OS's socket tables (sidecar.NewListenersDiscoverer), none where this OS shows none
//	sink      device.Bridge.SetListedPorts and RemoveListedPorts: the hook's listed set
//	reach     device.BridgeListenerReach, the hook's own code, as the viewer's badges
//	inputs    the host's interface addresses (net.InterfaceAddrs) and the daemon's forwards for the network, beside what
//	          the root reads of the Sidecar itself
//	claim     this desktop's overlay address through the network's filer at the allocator's draw, only where ur tun ip
//	          auto may claim one (BridgeComponentSettings.AutoAddressEnabled, §22.9's browsers check); none otherwise
//	overlay   ur tun carries the network (discovery's viewing)
//	hides     discovery's one hide set (D-LSTN-12), whose changes rebuild the list (bridge_discovery_wire.go), and its
//	          view prompted at each listed set the hook takes, so the Bonjour names follow the set (§26.8)
//	changes   each change of the bridge's state rebuilds the list
//
// It also registers the control methods `ur listeners` calls (sidecar.NewDaemonListeners) and ur status's method.
//
// Safe for concurrent use.

package main

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/protocol"
)

// The control method ur status reads each network's listeners by.
const urMethodStatusListeners = "status.listeners"

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urListenersMethods, urStatusListenersMethods)
}

// The listeners methods over a target that hosts Sidecars.
func urListenersMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	if _, ok := target.(*urDaemonNetwork); !ok {
		return nil
	}
	return sidecar.NewDaemonListeners(nil).Methods()
}

// The OS's tables for a daemon host, a seam a test replaces: none where this OS shows none.
var urListenersDiscovererOf = func(settings *sidecar.ListenersSettings) (sidecar.ListenersDiscoverer, error) {
	return sidecar.NewListenersDiscoverer(settings)
}

// The host's interface addresses, a seam a test replaces: every address net.InterfaceAddrs lists.
var urListenersInterfaceAddresses = func() []netip.Addr {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	held := []netip.Addr{}
	for _, addr := range addrs {
		if prefix, err := netip.ParsePrefix(addr.String()); err == nil {
			held = append(held, prefix.Addr().Unmap())
		}
	}
	return held
}

// What a network's listeners are bound over beside its bridge.
type urListenersBridge interface {
	SetListedPorts(ports []device.BridgeListedPort, generation uint64) error
	RemoveListedPorts(ports []device.BridgeListedPort) error
	AddChangeCallback(callback func()) func()
	Status() device.BridgeStatus
}

// What claims this host's address, the network's filer.
type urListenersClaimer interface {
	ClaimAddress(ctx context.Context, origin *sidecar.BridgeFileOrigin, address netip.Addr) (*sidecar.BridgeFiling, error)
}

// What startUrListeners binds a network's listeners over.
type urListenersArgs struct {
	Running  *sidecar.Sidecar
	Bridge   urListenersBridge
	Settings *sidecar.ListenersSettings
	// the network's discovery, nil where none runs
	Discovery *sidecar.BridgeDiscoveryComponent
	// whether ur tun carries the network; nil reads it does not
	Viewing func() bool
	// the daemon's forwards for the network; nil reads none
	Forwards func() []*sidecar.DaemonBridgeForwardStatus
	// the address claim, nil where none may be made
	Claimer urListenersClaimer
	// an enclave's agents' container, and whether the enclave runs an SSH server (sidecar.ListenersDaemonHostArgs); nil
	// and false on every other host
	Container sidecar.ListenersContainer
	SshServer bool
	Log       sidecar.Logger
}

// Binds a network's listeners beside its bridge (the file's comment) and answers the unbind, which the network's close
// runs; nothing where the Sidecar holds no listeners component or one is bound already, logged.
func startUrListeners(args *urListenersArgs) func() {
	running := args.Running
	log := args.Log
	if log == nil {
		log = sidecar.NewNoopLogger()
	}
	discoverer, err := urListenersDiscovererOf(args.Settings)
	if err != nil {
		discoverer = nil
		if !errors.Is(err, sidecar.ErrListenersNoDiscovery) {
			log.Warningf("[listeners]this host's socket tables do not open, so it lists none: %v", err)
		}
	}
	host := &sidecar.ListenersDaemonHostArgs{
		Discoverer:         discoverer,
		Sink:               &urListenersSink{bridge: args.Bridge},
		Reach:              urListenersReach,
		InterfaceAddresses: urListenersInterfaceAddresses,
		Forwards:           args.Forwards,
		Overlay:            args.Viewing,
		Discovery:          args.Discovery,
		Container:          args.Container,
		SshServer:          args.SshServer,
	}
	if args.Discovery != nil {
		discovery := args.Discovery
		// its Bonjour names follow the set the hook takes (§26.8): its host loop reads the set again
		host.OnListed = func(set *sidecar.ListenersListedSet) { discovery.ViewingChanged() }
	}
	if args.Claimer != nil {
		claimer, bridge := args.Claimer, args.Bridge
		host.ClaimAddress = func(ctx context.Context) error {
			if 0 < len(bridge.Status().Addresses) {
				return nil
			}
			// the person's confirmation of this desktop's own first list is the act that claims it (§26.6)
			_, err := claimer.ClaimAddress(ctx, &sidecar.BridgeFileOrigin{Act: sidecar.SidecarActConfirmed}, netip.Addr{})
			return err
		}
	}
	unbind, err := running.BindListenersDaemon(host)
	if err != nil {
		if discoverer != nil {
			discoverer.Close()
		}
		if !errors.Is(err, sidecar.ErrSidecarClosed) {
			log.Warningf("[listeners]a network lists nothing: %v", err)
		}
		return func() {}
	}
	// each change of the bridge's state, its maps and addresses among them, has the list built again
	removeChange := args.Bridge.AddChangeCallback(func() {
		if component, err := running.Listeners(); err == nil {
			component.Changed()
		}
	})
	return func() {
		removeChange()
		unbind()
	}
}

// The IP protocol numbers the device role keys its listed set by (device.BridgeListedPort).
const (
	urListenersIpprotoTcp uint32 = 6
	urListenersIpprotoUdp uint32 = 17
)

// A listeners protocol's IP protocol number.
func urListenersIpProtocol(proto protocol.ListenersProtocol) uint32 {
	if proto == protocol.ListenersProtocol_LISTENERS_PROTOCOL_UDP {
		return urListenersIpprotoUdp
	}
	return urListenersIpprotoTcp
}

// The listed set's ports as the device role takes them.
func urListenersDevicePorts(ports []sidecar.ListenersListedPort) []device.BridgeListedPort {
	listed := make([]device.BridgeListedPort, 0, len(ports))
	for _, port := range ports {
		listed = append(listed, device.BridgeListedPort{Protocol: urListenersIpProtocol(port.Protocol), Port: port.Port})
	}
	return listed
}

// The hook's listed set (sidecar.ListenersHookSink) over the network's bridge.
type urListenersSink struct {
	bridge urListenersBridge
}

// See sidecar.ListenersHookSink.
func (self *urListenersSink) SetListed(set *sidecar.ListenersListedSet, generation uint64) error {
	return self.bridge.SetListedPorts(urListenersDevicePorts(set.Ports()), generation)
}

// See sidecar.ListenersHookSink.
func (self *urListenersSink) Remove(ports []sidecar.ListenersListedPort) error {
	return self.bridge.RemoveListedPorts(urListenersDevicePorts(ports))
}

// The viewer's badges by the hook's own code (sidecar.ListenersReachFunction): device.BridgeListenerReach over the host's
// state as this viewer compiled it and the host's listed set from its file.
func urListenersReach(query *sidecar.ListenersReachQuery) sidecar.ListenersReach {
	result := device.BridgeListenerReach(query.State, urListenersDevicePorts(query.Listed.Ports()), connect.Id(query.Viewer),
		urListenersIpProtocol(query.Protocol), query.Port, query.Now, nil)
	switch result.Verdict {
	case device.BridgeListenerReachAllowAll:
		return sidecar.ListenersReach{Verdict: sidecar.ListenersReachAllowAll}
	case device.BridgeListenerReachListenersRule:
		return sidecar.ListenersReach{Verdict: sidecar.ListenersReachListenersRule}
	case device.BridgeListenerReachRule:
		return sidecar.ListenersReach{Verdict: sidecar.ListenersReachRule, RuleId: result.GrantId}
	case device.BridgeListenerReachShared:
		return sidecar.ListenersReach{Verdict: sidecar.ListenersReachShared}
	}
	return sidecar.ListenersReach{Verdict: sidecar.ListenersReachBlocked}
}

// ur status's method over a target that hosts Sidecars: each hosted network's publishing.
func urStatusListenersMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	network, ok := target.(*urDaemonNetwork)
	if !ok || network.daemon == nil {
		return nil
	}
	daemon := network.daemon
	return []*sidecar.DaemonMethod{{
		Name: urMethodStatusListeners,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			reply := &urStatusListenersReply{}
			for _, hosted := range daemon.Sidecars() {
				component, err := hosted.Sidecar.Listeners()
				if err != nil {
					continue
				}
				reply.Networks = append(reply.Networks, &urStatusListenersNetwork{
					NetworkId: hosted.NetworkId,
					Status:    sidecar.DaemonListenersStatusOf(component.Status()),
				})
			}
			return reply, nil
		},
	}}
}

// status.listeners' reply.
type urStatusListenersReply struct {
	Networks []*urStatusListenersNetwork `json:"networks,omitempty"`
}

// One network's publishing.
type urStatusListenersNetwork struct {
	NetworkId sidecar.Id                          `json:"network_id"`
	Status    *sidecar.DaemonListenersStatusReply `json:"status"`
}
