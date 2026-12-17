//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Join only the shared instances in the viewer's existing watch answers (QD-1863).
// The host's own services and listed entries have their own rows. A shared device
// can announce several services at its route address or be reachable by a map
// at the host's overlay address. Keep one row per label and address in either case.

package sidecar

import (
	"cmp"
	"net/netip"
	"slices"
	"time"
)

// The devices each host shares with this viewer now, keyed by host sidecar id.
// The caller owns the map and rows.
func (self *BridgeDiscoveryComponent) LanDevices() map[Id][]*ListenersAppLanDevice {
	return bridgeDiscoveryLanDevicesOf(self.View(), self.clock.Now())
}

// Ignore expired instances even if the next watch refresh has yet to run.
func bridgeDiscoveryLanDevicesOf(view []*BridgeDiscoveryViewInstance, now time.Time) map[Id][]*ListenersAppLanDevice {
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
		rows[instance.HostSidecarId] = append(rows[instance.HostSidecarId], held)
	}
	byHost := map[Id][]*ListenersAppLanDevice{}
	for hostId, held := range rows {
		slices.SortFunc(held, func(a row, b row) int {
			return cmp.Or(cmp.Compare(a.label, b.label), a.address.Compare(b.address))
		})
		for _, device := range slices.Compact(held) {
			byHost[hostId] = append(byHost[hostId], &ListenersAppLanDevice{Name: device.label, Address: device.address.String()})
		}
	}
	return byHost
}
