//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Bridge's lan_devices column from discovery (QD-1863, RESOLUTIONS.md's sdk-ui-bridge-lan-devices-source, option 2;
// DESIGN-UI BR2 and BR3's LAN devices; DESIGN §17.7.1): the shared instances each host's watch answered this viewer,
// one row a device, which the listeners' List joins into its device rows (ListenersHost.LanDevices) on a ur daemon.
//
//	which     the viewer's kept instances that are not the host's own: what §17.7.1's shared row publishes, a LAN
//	          device its person shared, so its own services and listed entries, which the listeners list holds as
//	          entries already, stay out
//	who       each instance its host answered this viewer by its own hook (§17.7.1's who sees what) and the viewer's
//	          checks kept (served by the config, routed to that host, TTL left), so a device the host's policy keeps
//	          from this viewer, or one its person did not share, is not there to join
//	row       per host, one row for each target host label and address: the label, the name the host shares the device
//	          by, and the address this viewer reaches it at, its route's, or the host's overlay address where one of the
//	          host's maps reaches it; sorted by name, then address
//
// It reads the view as discovery holds it now, so the column is empty while this device does not view (ur tun down and
// no advertising proxy) and on every platform that runs no discovery, a phone's among them. The names are the host's
// words, which a person reads; no MCP tool reads List (§17.7.1). Logs nothing.

package sidecar

import (
	"cmp"
	"net/netip"
	"slices"
	"time"
)

// The LAN devices each host shares with this viewer now, by the host's sidecar id (the file's comment): what the
// listeners' List joins as lan_devices. A fresh map the caller owns.
func (self *BridgeDiscoveryComponent) LanDevices() map[Id][]*ListenersAppLanDevice {
	return BridgeDiscoveryLanDevicesOf(self.View(), self.clock.Now())
}

// The LAN devices of view at now, by host (the file's which and row rows): its shared instances whose TTL is left, one
// row for each host label and address. Pure.
func BridgeDiscoveryLanDevicesOf(view []*BridgeDiscoveryViewInstance, now time.Time) map[Id][]*ListenersAppLanDevice {
	type row struct {
		label   string
		address netip.Addr
	}
	rows := map[Id][]row{}
	for _, instance := range view {
		if instance == nil || instance.Own || instance.HostLabel == "" || !instance.Address.Is4() ||
			!instance.Expires.After(now) {
			continue
		}
		held := row{label: instance.HostLabel, address: instance.Address}
		if !slices.Contains(rows[instance.HostSidecarId], held) {
			rows[instance.HostSidecarId] = append(rows[instance.HostSidecarId], held)
		}
	}
	byHost := map[Id][]*ListenersAppLanDevice{}
	for hostId, held := range rows {
		slices.SortFunc(held, func(a row, b row) int {
			return cmp.Or(cmp.Compare(a.label, b.label), a.address.Compare(b.address))
		})
		for _, device := range held {
			byHost[hostId] = append(byHost[hostId], &ListenersAppLanDevice{Name: device.label, Address: device.address.String()})
		}
	}
	return byHost
}
