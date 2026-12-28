//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !sidecar_http && !ios_extension

// The host daemon binds its one attach endpoint to the bridge's verified
// TCP flow (QD-2018). The two ends of a pipe are local to one accepted
// flow. There is no listener and no address-based lookup.

package sidecar

import (
	"context"
	"net"
	"net/netip"
	"sync"

	"github.com/urnetwork/connect"
)

// One private reference shared by the hook and this endpoint only.
type sshDeviceBridge struct {
	network Id
	owner   *Sidecar
	ctx     context.Context

	// The measured role can only serve the daemon's enclave Harness.
	enclave   bool
	sessions  sync.WaitGroup
	stateLock sync.Mutex
	endpoint  *SshDeviceEndpoint
}

// Only the hook creates these connections. Bind them to the service that
// accepted them and retain the delegation's original expiry.
type sshDeviceConn struct {
	net.Conn
	binding *sshDeviceBridge
	who     connect.BridgePrincipal
}

// Create a host-owned endpoint even while this device has no key.
// Missing or replaced keys are refused when the connection arrives.
func (self *Sidecar) DeviceSshBinding(ctx context.Context, network Id) *connect.EgressTcpEndpoint {
	if self == nil || network == (Id{}) || ctx == nil {
		return nil
	}
	bridge := &sshDeviceBridge{owner: self, network: network, ctx: ctx}
	return connect.NewEgressTcpEndpoint(bridge.accept)
}

// Logs why this device refused a session at its own port, once for each device and cause, for its person to read.
func (self *Sidecar) DeviceSshRefusals() func(sidecarId connect.Id, reason string) {
	causes := &sshDeviceProbes{}
	return func(sidecarId connect.Id, reason string) {
		if self.log == nil || !causes.newCause(Id(sidecarId), reason) {
			return
		}
		if sidecarId == (connect.Id{}) {
			self.log.Infof("[ssh]a session from an unknown device is refused here: %s", reason)
			return
		}
		self.log.Infof("[ssh]a session from device %s is refused here: %s", Id(sidecarId), reason)
	}
}

// Re-read the principal only from the accepted connection. Cancellation,
// an expired delegation or a connection from another binding refuses it.
// Connect and the serving context use the same real deadline.
func (self *sshDeviceBridge) flow(ctx context.Context, conn net.Conn) (Id, AclSubject, error) {
	bound, ok := conn.(*sshDeviceConn)
	if !ok || bound == nil || bound.binding != self || bound.Conn == nil || ctx.Err() != nil || self.ctx.Err() != nil ||
		bound.who.Subject == (connect.Id{}) || bound.who.Network != connect.Id(self.network) || bound.who.ShareId != (connect.Id{}) ||
		!(RealClock{}).Now().Before(bound.who.NotAfter) {
		return Id{}, AclSubject{}, ErrSshDeviceKeyRefused
	}
	return self.network, AclSidecarSubject(Id(bound.who.Subject)), nil
}

// Obtain one endpoint for the current enrollment. Its admission counters
// are shared across all principal connections on this network.
func (self *sshDeviceBridge) current() (*SshDeviceEndpoint, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.endpoint != nil && self.endpoint.local.active() {
		return self.endpoint, nil
	}
	if self.enclave {
		return nil, ErrSshDeviceKeyRefused
	}
	endpoint, err := self.owner.NewSshDeviceEndpoint(self.flow)
	if err != nil {
		return nil, err
	}
	if endpoint.local.network != self.network {
		return nil, ErrSshDeviceKeyRefused
	}
	self.endpoint = endpoint
	return endpoint, nil
}

// Return the upstream side of the pipe to the TCP sequence. Close both
// ends on shutdown, delegation expiry or a failed handshake.
func (self *sshDeviceBridge) accept(ctx context.Context, who connect.BridgePrincipal) (net.Conn, error) {
	upstream, server := net.Pipe()
	bound := &sshDeviceConn{Conn: server, binding: self, who: who}
	if _, _, err := self.flow(ctx, bound); err != nil {
		upstream.Close()
		server.Close()
		return nil, err
	}
	endpoint, err := self.current()
	if err != nil && !self.enclave {
		// the network's own configuration may have moved as the session came; no lock is held while that is followed
		err = self.owner.checkSshFollowed(ctx, func() error {
			var err error
			endpoint, err = self.current()
			return err
		})
	}
	if err != nil {
		upstream.Close()
		server.Close()
		// The other device sees a closed port, and this one's log why.
		if self.owner.log != nil {
			self.owner.log.Infof("[ssh]a session from device %s is not opened: %v", Id(who.Subject), err)
		}
		return nil, err
	}
	self.stateLock.Lock()
	if self.ctx.Err() != nil || self.endpoint != endpoint {
		self.stateLock.Unlock()
		upstream.Close()
		server.Close()
		return nil, ErrSshDeviceKeyRefused
	}
	self.sessions.Add(1)
	self.stateLock.Unlock()
	serve, cancel := context.WithDeadline(ctx, who.NotAfter)
	stop := context.AfterFunc(self.ctx, cancel)
	go func() {
		defer self.sessions.Done()
		defer stop()
		defer cancel()
		defer server.Close()
		// The other device learns only that it was refused, and this one's log why.
		if err := endpoint.Serve(serve, bound); err != nil && serve.Err() == nil && self.owner.log != nil {
			self.owner.log.Infof("[ssh]a session from another device ended: %v", err)
		}
	}()
	return upstream, nil
}

// Delegate to the same userspace bridge as an authenticated forward,
// while permitting only the selected device's current overlay route.
func (self *DaemonBridges) DialSshDevice(ctx context.Context, running *Sidecar, networkId, deviceId Id) (net.Conn, error) {
	return self.dialSshTarget(ctx, running, networkId, deviceId, false)
}

// Dial the selected incarnation only through its tagged route. A backend
// that knows only untagged devices cannot reach this service.
func (self *DaemonBridges) DialSshEnclave(ctx context.Context, running *Sidecar, networkId, deviceId Id) (net.Conn, error) {
	return self.dialSshTarget(ctx, running, networkId, deviceId, true)
}

// Dials an address one of the running Sidecar's own network's private names answers, through that network's bridge
// (Sidecar.InstallServiceEgressOverlay). A backend that dials none cannot reach it.
func (self *DaemonBridges) DialPrivate(ctx context.Context, running *Sidecar, networkId Id, address netip.AddrPort) (net.Conn, error) {
	if self == nil || running == nil || networkId == (Id{}) || !address.IsValid() {
		return nil, ErrDaemonBridgeUnwired
	}
	backend, err := self.backend(ctx, networkId, running)
	if err != nil {
		return nil, err
	}
	dialer, ok := backend.(interface {
		DialPrivate(context.Context, Id, netip.AddrPort) (net.Conn, error)
	})
	if !ok {
		return nil, ErrDaemonBridgeUnwired
	}
	return dialer.DialPrivate(ctx, networkId, address)
}

// Bind a dial to the running Sidecar's own network.
func (self *DaemonBridges) dialSshTarget(ctx context.Context, running *Sidecar, networkId, deviceId Id, enclave bool) (net.Conn, error) {
	if self == nil || running == nil || networkId == (Id{}) || deviceId == (Id{}) || ctx.Err() != nil {
		return nil, ErrRemoteHarnessUnavailable
	}
	backend, err := self.backend(ctx, networkId, running)
	if err != nil {
		return nil, err
	}
	if enclave {
		dialer, ok := backend.(interface {
			DialSshEnclave(context.Context, Id, Id) (net.Conn, error)
		})
		if !ok {
			return nil, ErrRemoteHarnessUnavailable
		}
		return dialer.DialSshEnclave(ctx, networkId, deviceId)
	}
	dialer, ok := backend.(interface {
		DialSshDevice(context.Context, Id, Id) (net.Conn, error)
	})
	if !ok {
		return nil, ErrRemoteHarnessUnavailable
	}
	return dialer.DialSshDevice(ctx, networkId, deviceId)
}
