//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// An app's and a page's way to their network's private names for calendar links and connected services
// (ServiceEgressOverlay; DESIGN-COMPUTE §25.8's exception, Q-MAILCAL-10), as ur's daemon has its bridge for one
// (cli/bridge_service_overlay.go):
//
//	names    a device's name right under one of the network's zones, which the zone publishes no record of: what the
//	         bridge's own zone answers. It is answered here, so a query for it never leaves the device
//	way      a window of the core's own to that one device (sidecar_new_connect_page_overlay.go), so it needs neither the
//	         VPN on nor a bridge in this process, and a browser, which can hold none, has the same way: straight to the
//	         running device that the name is of
//	who may  the network's rules, compiled here at every dial and again by the device that answers, which holds each port
//	         to them. A device that the rules don't let this one reach has no address here
//
// Names and addresses reach no log (I-13).

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
)

// A private name that the network's rules don't let this device reach, or that no device has now.
var ErrAppServiceOverlayRefused = errors.New("the network lets this device reach no such private name")

// One core's overlay for its services. Safe for concurrent use.
type appServiceOverlay struct {
	network pageOverlayNetwork
	overlay *PageOverlay
	// the zones of the network, nil while no label is known
	zones func() *BridgeNameZones
	// the devices by the name each is called by
	devices func() map[Id]string

	stateLock sync.Mutex
	// the devices of the addresses Resolve answered; a dial judges both again
	resolved map[netip.Addr]Id
}

var _ ServiceEgressOverlay = (*appServiceOverlay)(nil)

// Gives this core's calendar links and connected services the network's private names over links, until ctx ends or the
// answer is called, which ends every connection opened through it.
func (self *Sidecar) InstallAppServiceOverlay(ctx context.Context, links PageOverlayLinks) (func(), error) {
	if self.ctx == nil || links == nil {
		return nil, fmt.Errorf("%w: no running Sidecar or no links", ErrPageConnectArgs)
	}
	settings := DefaultPageOverlaySettings()
	settings.EveryPort = true
	network := newPageOverlaySidecarNetwork(self, settings)
	network.app = true
	overlay, err := newPageOverlay(ctx, self, network, links, settings)
	if err != nil {
		return nil, err
	}
	followed := NewMonitorValue[*BridgeNameZones](nil)
	stopZones := self.FollowBridgeNameZones(ctx, nil, func(names *BridgeNameZones) {
		followed.Set(names)
	})
	remove, err := self.InstallServiceEgressOverlay(newAppServiceOverlay(network, overlay, func() *BridgeNameZones {
		if names, _ := followed.Get(); names != nil {
			return names
		}
		// the label this device keeps, until the zone is read for the first time
		return self.bridgeNameZones(nil)
	}, self.deviceNames))
	if err != nil {
		stopZones()
		overlay.close()
		return nil, err
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			remove()
			stopZones()
			overlay.close()
		})
	}, nil
}

// An overlay over network's rules that dials by overlay.
func newAppServiceOverlay(network pageOverlayNetwork, overlay *PageOverlay, zones func() *BridgeNameZones, devices func() map[Id]string) *appServiceOverlay {
	return &appServiceOverlay{network: network, overlay: overlay, zones: zones, devices: devices, resolved: map[netip.Addr]Id{}}
}

// See ServiceEgressOverlay: whether host is one of the network's devices by its private name.
func (self *appServiceOverlay) PrivateName(host string) bool {
	_, _, ok := self.deviceOf(host)
	return ok
}

// See ServiceEgressOverlay: the address that the rules at the newest state give the device, which is one of the network.
func (self *appServiceOverlay) Resolve(ctx context.Context, host string) (netip.Addr, bool, error) {
	sidecarId, label, ok := self.deviceOf(host)
	if !ok {
		return netip.Addr{}, false, ErrAppServiceOverlayRefused
	}
	compiled, err := self.network.Compile(ctx, sidecarId)
	if err != nil {
		return netip.Addr{}, false, err
	}
	raw, ok := compiled.State.GetNames()[label]
	if !ok {
		return netip.Addr{}, false, ErrAppServiceOverlayRefused
	}
	address := netip.AddrFrom4([4]byte{byte(raw >> 24), byte(raw >> 16), byte(raw >> 8), byte(raw)})
	if _, err := pageOverlayLink(compiled, sidecarId, address); err != nil {
		return netip.Addr{}, false, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	// a device has one address, so what is held stays as many as the network's devices
	for held, id := range self.resolved {
		if id == sidecarId {
			delete(self.resolved, held)
		}
	}
	self.resolved[address] = sidecarId
	return address, true, nil
}

// See ServiceEgressOverlay: a connection to an address that Resolve answered, through a window to its device.
func (self *appServiceOverlay) Dial(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
	sidecarId, ok := func() (Id, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		sidecarId, ok := self.resolved[address.Addr()]
		return sidecarId, ok
	}()
	if !ok {
		return nil, ErrAppServiceOverlayRefused
	}
	return self.overlay.DialContext(ctx, "tcp4", sidecarId, address)
}

// The device whose private name host is, and its label.
func (self *appServiceOverlay) deviceOf(host string) (Id, string, bool) {
	return self.zones().deviceOf(strings.ToLower(strings.TrimSuffix(host, ".")), self.devices())
}
