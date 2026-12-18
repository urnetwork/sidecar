// The daemon's SSH client takes only the selected network's verified
// overlay route. A changed route never hands back a live connection.

package main

import (
	"context"
	"net"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/harnesslink"
)

// Dial only the current device route through the bridge. Its existing
// tunnel or userspace stack owns the receiver on this network.
func (self *urBridgeBackend) DialSshDevice(ctx context.Context, networkId, deviceId sidecar.Id) (net.Conn, error) {
	return self.dialSshTarget(ctx, networkId, deviceId)
}

// The specific incarnation's registration and key are checked on both
// sides. The bridge requires a tagged route for this connection.
func (self *urBridgeBackend) DialSshEnclave(ctx context.Context, networkId, deviceId sidecar.Id) (net.Conn, error) {
	if self.network == nil || self.network.networkId != networkId || self.network.enclaveDial == nil || deviceId == (sidecar.Id{}) {
		return nil, sidecar.ErrRemoteHarnessUnavailable
	}
	return self.network.enclaveDial(ctx, networkId, deviceId)
}

// A change of role, network or route invalidates the dial.
func (self *urBridgeBackend) dialSshTarget(ctx context.Context, networkId, deviceId sidecar.Id) (net.Conn, error) {
	if self.network == nil || self.network.networkId != networkId || deviceId == (sidecar.Id{}) {
		return nil, sidecar.ErrRemoteHarnessUnavailable
	}
	bridge, ok := self.network.bridge.(*device.Bridge)
	if !ok {
		return nil, sidecar.ErrRemoteHarnessUnavailable
	}
	resolve := bridge.DeviceSshAddress

	address, ok := resolve(connect.Id(networkId), connect.Id(deviceId))
	if !ok {
		return nil, sidecar.ErrRemoteHarnessUnavailable
	}
	conn, err := self.DialForward(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	current, ok := resolve(connect.Id(networkId), connect.Id(deviceId))
	if !ok || address != current || ctx.Err() != nil {
		conn.Close()
		return nil, sidecar.ErrRemoteHarnessUnavailable
	}
	return conn, nil
}

// A daemon network has one concrete client host. The bridge holds the
// receiver and watches route changes for the controller's lifetime.
func (self *urBridgeBuildArgs) installDeviceSsh(ctx context.Context, running *sidecar.Sidecar, network *urBridgeNetwork, bridge *device.Bridge) (func(), error) {
	if self.DaemonBridges == nil {
		return func() {}, nil
	}
	dial := func(ctx context.Context, networkId, deviceId sidecar.Id) (net.Conn, error) {
		if networkId != network.networkId {
			return nil, sidecar.ErrRemoteHarnessUnavailable
		}
		return self.DaemonBridges().DialSshDevice(ctx, running, networkId, deviceId)
	}
	dialEnclave := func(ctx context.Context, networkId, deviceId sidecar.Id) (net.Conn, error) {
		if networkId != network.networkId {
			return nil, sidecar.ErrRemoteHarnessUnavailable
		}
		return self.DaemonBridges().DialSshEnclave(ctx, running, networkId, deviceId)
	}
	links := &harnesslink.Links{Settings: device.DefaultBridgeSettings()}
	lifetime, cancel := context.WithCancel(ctx)
	network.enclaveDial = running.NewEnclaveSshDial(lifetime, links, func(networkId, peer sidecar.Id, agents bool) (*sidecar.AppSshRoute, error) {
		if !agents || network.networkId != networkId || lifetime.Err() != nil {
			return nil, sidecar.ErrHarnessRpcRefused
		}
		witness, ok := bridge.EnclaveSshRoute(connect.Id(networkId), connect.Id(peer))
		if !ok {
			return nil, sidecar.ErrHarnessRpcRefused
		}
		return harnesslink.PrivateRoute(witness, peer, func() bool {
			current, ok := bridge.EnclaveSshRoute(connect.Id(networkId), connect.Id(peer))
			return ok && current == witness && lifetime.Err() == nil
		}, func(changed, lost func()) func() { return bridge.AddChangeCallback(changed) })
	})
	remove, err := running.InstallSshRoster(dial, dialEnclave, bridge.AddChangeCallback)
	if err != nil {
		cancel()
		return nil, err
	}
	return func() { cancel(); remove() }, nil
}
