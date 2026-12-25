//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's own flow into a network's overlay (DESIGN-COMPUTE §25.8's exception, §23.7): what a service or a
// calendar at home, a private name of the network the person typed, is reached over.

package sidecar

import (
	"context"
	"net"
	"net/netip"
)

// A TCP connection to address over the bridge of running's network, as a forward dials it: over `ur tun` while that
// carries the network, else over the bridge's userspace stack, held to the network's rules either way.
// ErrDaemonBridgeUnwired where the daemon runs no bridge for the network.
func (self *DaemonBridges) DialOverlay(ctx context.Context, running *Sidecar, networkId Id, address netip.AddrPort) (net.Conn, error) {
	if self == nil || running == nil {
		return nil, ErrDaemonBridgeUnwired
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	backend, err := self.backend(ctx, networkId, running)
	if err != nil {
		return nil, err
	}
	return backend.DialForward(ctx, "tcp", address)
}
