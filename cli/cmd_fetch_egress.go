// The desktop daemon's exit parts for the sidecar's egress (DESIGN-COMPUTE §22.4's Path and Address checks rows;
// FETCH-M13-01, QD-1467), which the daemon installs on each network's Sidecar as it starts it (startUrConfigFollower):
//
//	dialer  under a network's policy of exits, a fetch's, a search's or a connection's window is a bridge link to the
//	        network's exit, which only cli can build, since the root imports no device/ (check/layering_test.go). The
//	        exit's own addresses, which §22.4's check refuses under exits, come from that exit, on the link: the dialer
//	        answers them from the Sidecar's ask of the exit its link names (Sidecar.SidecarEgressExitAddresses,
//	        EXIT_ADDRESSES over the Sidecar's own client generation), the one source the egress checks a session's
//	        answers against. No link to a policy's exit is built here yet, so OpenExit refuses and exits stays refused
//	        (egress_unavailable), closed, until it builds one as urBridgeHost.NewBridgeLink builds a route's: the exit
//	        the selector resolves to, a fixed window of one window client to it, in ProvideMode_Network, its
//	        WindowDelegation signed by the Sidecar, which signs only for a target its bridge compile links to, and the
//	        compile links no compute policy's exit yet. QD-1478 (question exit-own-addresses-egress-exit-link-delegation)
//	        has the compile resolve the compute block's exit selectors into links of their own and the daemon build each
//	        followed network's bridge when its follower stands; the fix track egress-exit-link builds that and this link
//	exit    this host's side of the same ask: the Sidecar's exit component (sidecar.ExitAddressesComponent), which
//	        answers a device its compile lets exit through this host with the addresses the OS lists for this host's
//	        interfaces (urExitInterfaceAddresses) and the public address api saw it come from

package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
)

// What OpenExit answers while no link to a policy's exit is built here (QD-1478), which the egress refuses as
// egress_unavailable.
var errUrFetchExitLinkUnbuilt = errors.New("no link to the policy's exit is built on this device yet")

// The daemon's sidecar.SidecarEgressExitDialer over one network's Sidecar (the file's dialer row). Safe for concurrent
// use.
type urFetchExitDialer struct {
	running *sidecar.Sidecar
}

var _ sidecar.SidecarEgressExitDialer = (*urFetchExitDialer)(nil)

// Refused egress_unavailable, closed, until the fix track egress-exit-link builds the link QD-1478 decides: the bridge
// compile's links to the compute block's exits, the daemon's bridge at each follower, and this window client to the
// exit the selector resolves to (the file's dialer row).
func (self *urFetchExitDialer) OpenExit(ctx context.Context, selector string, receive connect.ReceivePacketFunction) (sidecar.SidecarEgressLink, error) {
	return nil, errUrFetchExitLinkUnbuilt
}

// The own addresses of the exit link names, as that exit answered them on the link: the Sidecar's ask of it.
func (self *urFetchExitDialer) ExitAddresses(ctx context.Context, link sidecar.SidecarEgressLink) ([]netip.Addr, bool) {
	return self.running.SidecarEgressExitAddresses(ctx, link)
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

// Installs the daemon's exit parts on running, which keeps them for its life: the dialer its egress opens exits by and
// the exit component that answers this host's own addresses (the file's rows). A Sidecar whose build has neither logs
// why and goes on.
func installUrFetchExits(running *sidecar.Sidecar, log sidecar.Logger) {
	// the fetches' Accept-Language, the host's locale from the daemon's environment (cmd_fetch.go)
	installUrFetch(running, os.Getenv, log)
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
