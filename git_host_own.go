//go:build !ios_extension && !sidecar_http

// The device's own connection to a git host whose SSH is on a port no way out carries, as a person's own server on
// port 22 (DESIGN-THIRD-PASS.md entry 6, §57; CO-191, owner decision 1157). Every other dial of the core is held to
// EgressPortAllowed, an agent's shell and every exit's included, and stays so. This one takes the port the person typed:
//
//	who      a host on the person's list whose row says so (GitHostConfirmed.OwnConnection), and the one read of a
//	         host's key before they confirm it. Each is an act of theirs, made after the page said that the host then
//	         sees this device's address. Neither is ever taken because another way failed
//	where    the host and port of that row, which it ends with. A port the ways out carry is refused here, and a host
//	         of the release's table is reached at its own port there
//	what     gitHostOpen's and probeGitHostKey's sessions, whose first bytes are SSH's. Nothing else calls it
//	team     git's exits in the network's policy turn it off, read at each dial
//	address  looked up and checked as on every other way: one loopback, private, link-local or overlay address refuses
//	         the whole answer, and the connection is pinned to what was checked
//
// A cloud computer has no own connection, and neither has a browser, where such a host is refused by a name of its own: only
// an app reaches it.

package sidecar

import (
	"context"
	"errors"
	"net"
	"net/netip"
)

var (
	// The person's team sends git through its exit, which carries no such port.
	ErrGitHostOwnOff = errors.New("git: your team sends git hosts through its own exit, which can't reach this host's port")
	// A device that has no own connection, as a browser, and never gets one.
	ErrGitHostOwnNever = errors.New("git: a browser can't reach this host's port; an app on a phone or a computer can")
	// A host whose port the ways out carry.
	ErrGitHostOwnUnneeded = errors.New("git: this host doesn't need the device's own connection")
)

// A window of the device's own connection (ServiceEgressDirect's) with the one dial that takes a git host's port.
type gitHostOwnSession interface {
	ServiceEgressDialSession
	dialGitHost(ctx context.Context, port uint16, addrs []netip.Addr) (net.Conn, error)
}

// Whether a port, 0 for SSH's own, is one that no way out carries.
func gitHostOwnPort(port int) bool {
	if port == 0 {
		port = gitHostDefaultPort
	}
	return 0 < port && port <= 65535 && !EgressPortAllowed(uint16(port), DefaultFetchSettings())
}

// Nil where the network's policy leaves the device's own connection to its members, ErrGitHostOwnOff where git goes by
// the team's exits, and ErrGitHostOwnNever on a device that has none. Any other error refuses too.
func (self *gitHostEgress) OwnAllowed() error {
	if self.ownNever {
		return ErrGitHostOwnNever
	}
	route, err := self.choice()
	if err != nil {
		return err
	}
	switch route.Egress {
	case AclComputeEgressAuto, AclComputeEgressDirect:
		return nil
	}
	return ErrGitHostOwnOff
}

// See gitHostOpenArgs.DialOwn.
func (self *gitHostEgress) DialOwn(ctx context.Context, host string, port int) (net.Conn, error) {
	if err := self.OwnAllowed(); err != nil {
		return nil, err
	}
	if self.own == nil || !gitHostOwnPort(port) {
		return nil, ErrGitHostPort
	}
	return gitHostDialBy(ctx, self.own, &ServiceEgressDialArgs{Egress: AclComputeEgressDirect}, host, func(session ServiceEgressDialSession, addrs []netip.Addr) (net.Conn, error) {
		own, is := session.(gitHostOwnSession)
		if !is {
			return nil, ErrGitHostUnreachable
		}
		return own.dialGitHost(ctx, uint16(port), addrs)
	})
}
