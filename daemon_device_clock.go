//go:build !js && !ios && !android && !sdk_mobile_bind

// The daemon's own measure of the device clock (DESIGN-MCP.md §51.27; START-6): how far this computer's clock is off
// api's, from the Dates of the answers its hosted networks already got, with no request made for it. ur daemon installs
// it as the device's DeviceClockSkewSource (device_clock.go), so `ur status` and an MCP answer name a wrong clock with
// the words the apps use, instead of a platform that can't be reached.
//
// How an answer measures the clock: api_device_clock.go.

package sidecar

import (
	"time"
)

// The skew of this device's clock against api's: unknown before any hosted network's api answered with a Date.
func (self *Daemon) DeviceClockSkew() DeviceClockSkew {
	var newest *SidecarApi
	var receivedAt time.Time
	for _, network := range self.Sidecars() {
		api := network.Sidecar.sidecarApi
		if api == nil {
			continue
		}
		if _, received := api.lastApiTime(); receivedAt.Before(received) {
			newest, receivedAt = api, received
		}
	}
	return newest.deviceClockSkew(self.settings.Local.ClockSkewThreshold)
}
