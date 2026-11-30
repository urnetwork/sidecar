// The desktop daemon's exit dialer for the sidecar's egress (DESIGN-COMPUTE §22.4's Path row; FETCH-M13-01): under a
// network's policy of exits, a fetch's, a search's or a connection's window is a bridge link to the network's exit,
// which only cli can build, since the root imports no device/ (check/layering_test.go), and so the daemon installs
// this dialer on each network's Sidecar as it starts it (startUrConfigFollower).
//
// §22.4's check refuses the exit's own addresses under exits, and refuses exits itself while those are unknown. No
// statement a device reads carries an exit's own addresses (the question fetch-m13-01-exit-own-addresses), so every
// selector answers them unknown and the egress refuses exits with egress_exit_unknown before any link opens; OpenExit,
// which the egress never reaches while that holds, refuses alike rather than open a link whose check it cannot make.
// Once a source of the exit's own addresses lands, OpenExit builds the link as urBridgeHost.NewBridgeLink builds a
// route's: a fixed window of one window client to the exit, in ProvideMode_Network, its WindowDelegation signed by
// the Sidecar.

package main

import (
	"context"
	"errors"
	"net/netip"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
)

// What OpenExit answers while an exit's own addresses have no source.
var errUrFetchExitUnknown = errors.New("the exit's own addresses are not known, so no link to it opens")

// The daemon's sidecar.SidecarEgressExitDialer (the file's comment). Safe for concurrent use.
type urFetchExitDialer struct{}

var _ sidecar.SidecarEgressExitDialer = urFetchExitDialer{}

// Unknown for every selector: no statement carries an exit's own addresses.
func (self urFetchExitDialer) ExitAddresses(selector string) ([]netip.Addr, bool) {
	return nil, false
}

// Refused, closed, while the exit's own addresses are unknown.
func (self urFetchExitDialer) OpenExit(ctx context.Context, selector string, receive connect.ReceivePacketFunction) (sidecar.SidecarEgressLink, error) {
	return nil, errUrFetchExitUnknown
}

// Installs the daemon's exit dialer on running, which keeps it for its life. A Sidecar whose build has no egress logs
// why and goes on.
func installUrFetchExitDialer(running *sidecar.Sidecar, log sidecar.Logger) {
	if _, err := running.InstallSidecarEgressExitDialer(urFetchExitDialer{}); err != nil && log.V(1).Enabled() {
		log.Infof("[ur]a network's egress takes no exit dialer: %s", err)
	}
}
