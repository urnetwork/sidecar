//go:build !ios_extension && !sidecar_http

// The way out to an outside git host (DESIGN-THIRD-PASS.md entry 6, §57; CO-191): the one the person chose for what
// their agents reach, and never another when that one fails. The name is looked up through the same window, each
// address held to DESIGN-COMPUTE §22.4's checks, so a host's name never leads into this device or its network, and the
// connection pinned to what was checked. An exit carries SSH on 443 and on the ports from 1024; one that isn't carried
// is refused by its own name, since nothing the agent tries again helps. The way to such a host is another one, which
// the person gives it (git_host_own.go).

package sidecar

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
)

// Dials hosts by the way the person chose.
type gitHostEgress struct {
	dialer ServiceEgressDialer
	// The person's choice, read anew at each dial.
	choice func() (*ServiceEgressDialArgs, error)
	// The device's own connection, for DialOwn alone; nil for none.
	own ServiceEgressDialer
	// Whether this device can have none at all, as a browser: a port that no way out carries is refused for good then.
	ownNever bool
}

// See gitHostOpenArgs.Dial.
func (self *gitHostEgress) Dial(ctx context.Context, host string, port int) (net.Conn, error) {
	args, err := self.choice()
	if err != nil {
		return nil, err
	}
	conn, err := gitHostDialBy(ctx, self.dialer, args, host, func(session ServiceEgressDialSession, addrs []netip.Addr) (net.Conn, error) {
		return session.DialPinned(ctx, host, uint16(port), addrs)
	})
	if self.ownNever && errors.Is(err, ErrGitHostPort) {
		return nil, ErrGitHostOwnNever
	}
	return conn, err
}

// Opens a window of dialer, looks host up in it, and connects by dial to what was checked.
func gitHostDialBy(ctx context.Context, dialer ServiceEgressDialer, args *ServiceEgressDialArgs, host string, dial func(session ServiceEgressDialSession, addrs []netip.Addr) (net.Conn, error)) (net.Conn, error) {
	session, err := dialer.Session(ctx, args)
	if err != nil {
		return nil, err
	}
	conn, err := func() (net.Conn, error) {
		addrs, err := session.Resolve(ctx, host)
		if err != nil {
			return nil, err
		}
		// beneath the way out's own checks, which refuse more: no answer that names this device or its network is used,
		// not even in part
		if len(addrs) == 0 || slices.ContainsFunc(addrs, serviceEgressAddressFloorRefuses) {
			return nil, ErrGitHostUnreachable
		}
		return dial(session, addrs)
	}()
	if err != nil {
		session.Close()
		if SidecarEgressCodeOf(err) == SidecarEgressCodePortRefused {
			return nil, ErrGitHostPort
		}
		return nil, err
	}
	return &gitHostEgressConn{Conn: conn, session: session}, nil
}

// A connection that ends its window with it.
type gitHostEgressConn struct {
	net.Conn
	session ServiceEgressDialSession
	ending  sync.Once
}

// Closes the connection, then ends its egress session once.
func (self *gitHostEgressConn) Close() error {
	err := self.Conn.Close()
	self.ending.Do(func() { self.session.Close() })
	return err
}
