// The daemon's way to its network's private names for what a person connects by hand: a service of their own at home,
// and a calendar served there (DESIGN-COMPUTE §25.8's exception, §23.7's Names and addresses; Q-MAILCAL-10). It is the
// sidecar.ServiceEgressOverlay each network's Sidecar takes with the network's bridge and gives back with it:
//
//	name     one under the zones the network's private names answer under (§12.9), known or not, so a name of the
//	         network that no device holds is never asked of a public resolver
//	address  what the bridge's local zone answers now, which holds the network's sidecars alone, so each one is spoken to
//	         over a flow Required mode encrypts end to end and may speak plain http (§23.7's Scheme and ports)
//	dial     the bridge's, as a forward's: over `ur tun` while it carries the network, else over the userspace stack.
//	         Only to an address the bridge routes, before the dial and once it is open, so nothing meant for the overlay
//	         leaves by the device's own network

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/device"
)

// A private name, or an address of one, the bridge reaches no device at now.
var errUrServiceOverlayUnreached = errors.New("the network's bridge reaches no device there")

// See the file's comment. Safe for concurrent use.
type urServiceOverlay struct {
	// The zones the network's private names answer under now (Sidecar.PrivateNameZones).
	zones func() []string
	// The bridge's zone of the state in force, nil before one (device.Bridge.LocalZone).
	localZone func() connect.LocalZone
	// What the bridge routes now (device.Bridge.Routes).
	routes func() []netip.Prefix
	dial   func(ctx context.Context, address netip.AddrPort) (net.Conn, error)
}

var _ sidecar.ServiceEgressOverlay = (*urServiceOverlay)(nil)

// See sidecar.ServiceEgressOverlay.
func (self *urServiceOverlay) PrivateName(host string) bool {
	return slices.ContainsFunc(self.zones(), func(zone string) bool {
		return zone != "" && strings.HasSuffix(host, "."+strings.ToLower(zone))
	})
}

// See sidecar.ServiceEgressOverlay.
func (self *urServiceOverlay) Resolve(ctx context.Context, host string) (netip.Addr, bool, error) {
	if err := ctx.Err(); err != nil {
		return netip.Addr{}, false, err
	}
	zone := self.localZone()
	if zone == nil {
		return netip.Addr{}, false, fmt.Errorf("%w: it has read no state of the network yet", errUrServiceOverlayUnreached)
	}
	addrs, _, owned := zone.Answer(host, uint16(dnsmessage.TypeA))
	if !owned || len(addrs) == 0 {
		return netip.Addr{}, false, fmt.Errorf("%w: its zone answers no address for the name", errUrServiceOverlayUnreached)
	}
	return addrs[0], true, nil
}

// Whether the bridge routes address now.
func (self *urServiceOverlay) routed(address netip.Addr) bool {
	return slices.ContainsFunc(self.routes(), func(route netip.Prefix) bool { return route.Contains(address.Unmap()) })
}

// See sidecar.ServiceEgressOverlay.
func (self *urServiceOverlay) Dial(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
	if !self.routed(address.Addr()) {
		return nil, fmt.Errorf("%w: it routes no such address", errUrServiceOverlayUnreached)
	}
	conn, err := self.dial(ctx, address)
	if err != nil {
		return nil, err
	}
	if !self.routed(address.Addr()) {
		conn.Close()
		return nil, fmt.Errorf("%w: its route went as the connection opened", errUrServiceOverlayUnreached)
	}
	return conn, nil
}

// Gives running the way to its network's private names over bridge; the answer takes it back. Nothing where the daemon
// dials over no bridge.
func (self *urBridgeBuildArgs) installServiceOverlay(running *sidecar.Sidecar, networkId sidecar.Id, bridge *device.Bridge) (func(), error) {
	if self.DaemonBridges == nil {
		return func() {}, nil
	}
	return running.InstallServiceEgressOverlay(&urServiceOverlay{
		zones:     running.PrivateNameZones,
		localZone: bridge.LocalZone,
		routes:    bridge.Routes,
		dial: func(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
			return self.DaemonBridges().DialOverlay(ctx, running, networkId, address)
		},
	})
}
