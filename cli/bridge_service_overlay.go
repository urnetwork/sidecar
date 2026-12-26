// The daemon's way to its network's private names for connected services and calendar links (DESIGN-COMPUTE §25.8's
// exception, Q-MAILCAL-10; sidecar.ServiceEgressOverlay): the names the bridge's own zone answers, §12.9's, and a dial
// through the network's bridge as any of this device's own flows, so the ACL holds it. An address no route of the
// bridge carries is refused before a packet leaves, so none is dialed through the machine's own network.

package cli

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
)

// What a private name that the bridge does not reach now answers.
var errUrServiceOverlayUnreachable = errors.New("the network's bridge reaches no such private name")

// The DNS type of an address record, which the zone answers with the overlay address.
const urServiceOverlayQtypeA = 1

// One network's overlay for connected services. Safe for concurrent use.
type urServiceOverlay struct {
	// The names in force, nil before a state.
	zone func() connect.LocalZone
	// The sidecar that holds an overlay address, an error for none of the network.
	resolve func(ctx context.Context, address string) (sidecar.Id, error)
	dial    func(ctx context.Context, address netip.AddrPort) (net.Conn, error)
}

var _ sidecar.ServiceEgressOverlay = (*urServiceOverlay)(nil)

// Whether the network's zone in force owns host. Another host under the same zone is a published one, reached as any
// public host.
func (self *urServiceOverlay) PrivateName(host string) bool {
	zone := self.zone()
	if zone == nil {
		return false
	}
	_, _, owned := zone.Answer(host, urServiceOverlayQtypeA)
	return owned
}

// The address the zone answers, and whether a sidecar of this network holds it: a share's host is none.
func (self *urServiceOverlay) Resolve(ctx context.Context, host string) (netip.Addr, bool, error) {
	zone := self.zone()
	if zone == nil {
		return netip.Addr{}, false, errUrServiceOverlayUnreachable
	}
	addrs, _, owned := zone.Answer(host, urServiceOverlayQtypeA)
	if !owned || len(addrs) == 0 {
		return netip.Addr{}, false, errUrServiceOverlayUnreachable
	}
	address := addrs[0]
	if self.resolve == nil {
		return address, false, nil
	}
	_, err := self.resolve(ctx, address.String())
	return address, err == nil, nil
}

// A TCP connection through the network's bridge.
func (self *urServiceOverlay) Dial(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
	return self.dial(ctx, address)
}

// Dials an overlay address of this network, over ur tun while it is up and the userspace stack otherwise
// (DialForward). The route must stand before the dial and after it.
func (self *urBridgeBackend) DialPrivate(ctx context.Context, networkId sidecar.Id, address netip.AddrPort) (net.Conn, error) {
	routed := func() bool {
		return self.network != nil && self.network.networkId == networkId && self.network.bridge != nil &&
			slices.ContainsFunc(self.network.bridge.Routes(), func(route netip.Prefix) bool { return route.Contains(address.Addr()) })
	}
	if !routed() {
		return nil, errUrServiceOverlayUnreachable
	}
	conn, err := self.DialForward(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	if !routed() || ctx.Err() != nil {
		conn.Close()
		return nil, errUrServiceOverlayUnreachable
	}
	return conn, nil
}

// Gives running's connected services and calendar links the network's private names for as long as its bridge stands.
// The answer takes them away.
func (self *urBridgeBuildArgs) installServiceOverlay(running *sidecar.Sidecar, network *urBridgeNetwork, zone func() connect.LocalZone) (func(), error) {
	if self.DaemonBridges == nil {
		return func() {}, nil
	}
	overlay := &urServiceOverlay{
		zone: zone,
		dial: func(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
			return self.DaemonBridges().DialPrivate(ctx, running, network.networkId, address)
		},
	}
	if network.config != nil {
		overlay.resolve = network.config.Resolve
	}
	return running.InstallServiceEgressOverlay(overlay)
}
