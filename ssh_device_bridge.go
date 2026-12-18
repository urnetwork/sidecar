//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The host daemon binds its one attach endpoint to the bridge's verified
// TCP flow (QD-2018). The two ends of a pipe are local to one accepted
// flow. There is no listener and no address-based lookup.

package sidecar

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/urnetwork/connect"
)

// One private reference shared by the hook and this endpoint only.
type sshDeviceBridge struct {
	network Id
	owner   *Sidecar
	ctx     context.Context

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

// Re-read the principal only from the accepted connection. Cancellation,
// an expired delegation or a connection from another binding refuses it.
func (self *sshDeviceBridge) flow(ctx context.Context, conn net.Conn) (Id, AclSubject, error) {
	bound, ok := conn.(*sshDeviceConn)
	if !ok || bound == nil || bound.binding != self || bound.Conn == nil || ctx.Err() != nil || self.ctx.Err() != nil ||
		bound.who.Subject == (connect.Id{}) || bound.who.Network != connect.Id(self.network) || bound.who.ShareId != (connect.Id{}) ||
		!time.Now().Before(bound.who.NotAfter) {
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
	if err != nil {
		upstream.Close()
		server.Close()
		return nil, err
	}
	serve, cancel := context.WithDeadline(ctx, who.NotAfter)
	stop := context.AfterFunc(self.ctx, cancel)
	go func() {
		defer stop()
		defer cancel()
		defer server.Close()
		_ = endpoint.Serve(serve, bound)
	}()
	return upstream, nil
}

// Delegate to the same userspace bridge as an authenticated forward,
// while permitting only the selected device's current overlay route.
func (self *DaemonBridges) DialSshDevice(ctx context.Context, running *Sidecar, networkId, deviceId Id) (net.Conn, error) {
	if self == nil || running == nil || networkId == (Id{}) || deviceId == (Id{}) || ctx.Err() != nil {
		return nil, ErrRemoteHarnessUnavailable
	}
	backend, err := self.backend(ctx, networkId, running)
	if err != nil {
		return nil, err
	}
	dialer, ok := backend.(interface {
		DialSshDevice(context.Context, Id, Id) (net.Conn, error)
	})
	if !ok {
		return nil, ErrRemoteHarnessUnavailable
	}
	return dialer.DialSshDevice(ctx, networkId, deviceId)
}
