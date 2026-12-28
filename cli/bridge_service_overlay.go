// The daemon's way to its network's private names for what a person connects by hand: a service of their own at home,
// and a calendar served there (DESIGN-COMPUTE §25.8's exception, §23.7's Names and addresses; Q-MAILCAL-10). It is the
// sidecar.ServiceEgressOverlay each network's Sidecar takes with the network's bridge and gives back with it:
//
//	name     one under the zones the network's private names answer under (§12.9), known or not, so a name of the
//	         network that no device holds is never asked of a public resolver. A name the network publishes there is
//	         none: it is reached as any public host
//	address  what the bridge's local zone answers now, and whether a sidecar of this network holds it, which a share's
//	         host does not: each one is spoken to over a flow Required mode encrypts end to end and may speak plain http
//	         (§23.7's Scheme and ports)
//	dial     the bridge's, as a forward's: over `ur tun` while it carries the network, else over the userspace stack, so
//	         the ACL holds it as any of this device's own flows. Only to an address the bridge routes, before the dial and
//	         once it is open, so nothing meant for the overlay leaves by the device's own network

package cli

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
)

// A private name, or an address of one, the bridge reaches no device at now.
var errUrServiceOverlayUnreached = errors.New("the network's bridge reaches no device there")

// See the file's comment. Safe for concurrent use.
type urServiceOverlay struct {
	// The zones the network's private names answer under now (Sidecar.PrivateNameZones).
	zones func() []string
	// The labels right under those zones that the network publishes (sidecar.BridgeNameZones.PublishedNames), nil for
	// none.
	published func() []string
	// The bridge's zone of the state in force, nil before one (device.Bridge.LocalZone).
	localZone func() connect.LocalZone
	// The sidecar that holds an overlay address, an error for none of the network; nil says none of each.
	resolve func(ctx context.Context, address string) (sidecar.Id, error)
	// What the bridge routes now (device.Bridge.Routes).
	routes func() []netip.Prefix
	dial   func(ctx context.Context, address netip.AddrPort) (net.Conn, error)
}

var _ sidecar.ServiceEgressOverlay = (*urServiceOverlay)(nil)

// See sidecar.ServiceEgressOverlay.
func (self *urServiceOverlay) PrivateName(host string) bool {
	label, under := "", false
	for _, zone := range self.zones() {
		if zone == "" {
			continue
		}
		if label, under = strings.CutSuffix(host, "."+strings.ToLower(zone)); under {
			break
		}
	}
	if !under {
		return false
	}
	if zone := self.localZone(); zone != nil {
		if _, _, owned := zone.Answer(host, uint16(dnsmessage.TypeA)); owned {
			return true
		}
	}
	return self.published == nil || !slices.Contains(self.published(), label)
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
	if self.resolve == nil {
		return addrs[0], false, nil
	}
	_, err := self.resolve(ctx, addrs[0].String())
	return addrs[0], err == nil, nil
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
	if !self.routed(address.Addr()) || ctx.Err() != nil {
		conn.Close()
		return nil, fmt.Errorf("%w: its route went as the connection opened", errUrServiceOverlayUnreached)
	}
	return conn, nil
}

// Dials an overlay address of networkId, over ur tun while it is up and the userspace stack otherwise (DialForward),
// for the network of this backend alone and only where its bridge routes the address.
func (self *urBridgeBackend) DialPrivate(ctx context.Context, networkId sidecar.Id, address netip.AddrPort) (net.Conn, error) {
	if self.network == nil || self.network.networkId != networkId || self.network.bridge == nil {
		return nil, errUrServiceOverlayUnreached
	}
	return (&urServiceOverlay{
		routes: self.network.bridge.Routes,
		dial: func(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
			return self.DialForward(ctx, "tcp", address)
		},
	}).Dial(ctx, address)
}

// Gives running the way to its network's private names over wire's bridge; the answer takes it back. Nothing where the
// daemon dials over no bridge.
func (self *urBridgeBuildArgs) installServiceOverlay(running *sidecar.Sidecar, network *urBridgeNetwork, wire *urBridgeWire) (func(), error) {
	if self.DaemonBridges == nil {
		return func() {}, nil
	}
	overlay := &urServiceOverlay{
		zones:     running.PrivateNameZones,
		published: wire.publishedNames,
		localZone: wire.bridge.LocalZone,
		routes:    wire.bridge.Routes,
		dial: func(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
			return self.DaemonBridges().DialPrivate(ctx, running, network.networkId, address)
		},
	}
	if network.config != nil {
		overlay.resolve = network.config.Resolve
	}
	return running.InstallServiceEgressOverlay(overlay)
}
