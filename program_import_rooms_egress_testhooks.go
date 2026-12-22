//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// A room's connections as its container opens them, dialed as the product's own are, through its device's exits. No
// release build has this file.

package sidecar

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
)

// A connection whose egress session ends with it.
type programImportTunnel struct {
	net.Conn
	session *SidecarEgressSession
	once    sync.Once
}

// Closes the connection, and with it the session it left through, once.
func (self *programImportTunnel) Close() error {
	err := self.Conn.Close()
	self.once.Do(func() { err = errors.Join(err, self.session.Close()) })
	return err
}

// Dials host at one of addrs on port 443 through an exit, as the enclave's own egress leaves (§43.8). Each address is
// checked again. The caller closes the connection.
func (self *ProgramImportPublicForTest) Tunnel(ctx context.Context, host string, addrs []netip.Addr) (net.Conn, error) {
	egress, err := self.device.SidecarEgress()
	if err != nil {
		return nil, err
	}
	session, err := egress.Session(ctx, &SidecarEgressSessionArgs{Egress: AclComputeEgressAuto})
	if err != nil {
		return nil, err
	}
	conn, err := session.DialPinned(ctx, host, 443, addrs)
	if err != nil {
		return nil, errors.Join(err, session.Close())
	}
	return &programImportTunnel{Conn: conn, session: session}, nil
}
