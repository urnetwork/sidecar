//go:build linux && ur_enclave

// The enclave daemon's side of its egress mode (DESIGN-COMPUTE §11.8; sidecar.EnclaveEgressTun): the bridge's rule for
// default traffic, ur tun's routes, auto's destination, the resolver's way out and the kernel's forwarding, changed
// together and read back. What a mode closes is closed before anything opens, and its open connections end with it: a
// link's with the link, and those over the tun with the route that carried them.

package cli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The measured enclave's bridge (device.Bridge.SetEnclaveEgress).
type urEnclaveEgressBridge interface {
	SetEnclaveEgress(mode bridge.BridgeEgressMode) error
}

// What a mode turns on and off beside the bridge and the tun.
type urEnclaveEgressSwitch interface {
	SetOn(on bool)
}

type urEnclaveEgressTun struct {
	// auto's way out, and the public resolvers
	destination urEnclaveEgressSwitch
	resolver    urEnclaveEgressSwitch
	// the containers' replies on the tun, and on the host's interfaces under direct
	forward func(tunInterface string, direct bool) error
	// the daemon's bridge and tun, nil until it follows its network's config
	bridge func() (urEnclaveEgressBridge, error)
	tunUp  func(change *urTunChoiceChange) (*urTunStatus, error)

	applyLock sync.Mutex
}

var _ sidecar.EnclaveEgressTun = (*urEnclaveEgressTun)(nil)

// Applies mode and answers once the bridge and the tun say that they hold it.
func (self *urEnclaveEgressTun) SetEgress(ctx context.Context, mode sidecar.EnclaveEgressMode) error {
	self.applyLock.Lock()
	defer self.applyLock.Unlock()
	if mode != sidecar.EnclaveEgressAuto {
		self.destination.SetOn(false)
	}
	self.resolver.SetOn(false)
	if err := ctx.Err(); err != nil {
		return err
	}
	bridgeMode, on := bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE, true
	switch mode {
	case sidecar.EnclaveEgressAuto:
		bridgeMode = bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO
	case sidecar.EnclaveEgressExits:
		bridgeMode = bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS
	case sidecar.EnclaveEgressNone, sidecar.EnclaveEgressDirect:
		on = false
	default:
		return fmt.Errorf("%w: mode %q", sidecar.ErrEnclaveEgressNotApplied, mode)
	}
	if self.bridge == nil || self.tunUp == nil {
		return fmt.Errorf("%w: the daemon has no tun yet", sidecar.ErrEnclaveEgressNotApplied)
	}
	enclaveBridge, err := self.bridge()
	if err != nil {
		return errors.Join(sidecar.ErrEnclaveEgressNotApplied, err)
	}
	if err := enclaveBridge.SetEnclaveEgress(bridgeMode); err != nil {
		return errors.Join(sidecar.ErrEnclaveEgressNotApplied, err)
	}
	// route local traffic stays off: while no destination stands, the tun refuses what it takes
	off := false
	tun, err := self.tunUp(&urTunChoiceChange{DefaultEgress: &on, RouteLocal: &off})
	if err != nil {
		return errors.Join(sidecar.ErrEnclaveEgressNotApplied, err)
	}
	if !urEnclaveEgressStands(tun, mode) {
		return fmt.Errorf("%w: ur tun holds %s with its default route %t", sidecar.ErrEnclaveEgressNotApplied, tun.EgressMode, tun.DefaultRoute)
	}
	if err := self.forward(tun.Device, mode == sidecar.EnclaveEgressDirect); err != nil {
		return err
	}
	if mode == sidecar.EnclaveEgressAuto {
		self.destination.SetOn(true)
	}
	if mode != sidecar.EnclaveEgressNone {
		self.resolver.SetOn(true)
	}
	return nil
}

// Whether the tun holds mode: its default route on under auto and exits alone, and never the host's own route in its
// place.
func urEnclaveEgressStands(tun *urTunStatus, mode sidecar.EnclaveEgressMode) bool {
	if tun == nil || tun.SyncError != "" || tun.RouteLocal || tun.ExitsHeld {
		return false
	}
	switch mode {
	case sidecar.EnclaveEgressAuto, sidecar.EnclaveEgressExits:
		return tun.EgressMode == string(mode) && tun.DefaultEgress && tun.DefaultRoute
	}
	return tun.EgressMode == string(sidecar.EnclaveEgressNone) && !tun.DefaultEgress && !tun.DefaultRoute
}

// A container's nameserver answers through the bridge's own resolver, over the tun as every program of this device asks
// it: the network's names, and the others as the egress mode lets them be asked.
func urEnclaveContainerDns(bridges *urBridgeDaemon) sidecar.EnclaveContainerDnsAnswer {
	dialer := &net.Dialer{}
	return func(ctx context.Context, query []byte) ([]byte, error) {
		tun := bridges.tunStatus()
		if tun == nil {
			return nil, errUrBridgeUnwired
		}
		resolver, err := netip.ParseAddr(tun.Resolver)
		if err != nil {
			return nil, err
		}
		return urDnsExchange(ctx, dialer, resolver, query)
	}
}
