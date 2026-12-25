//go:build !js && !ios && !android && !sdk_mobile_bind

// The daemon's own measure of the device clock (DESIGN-MCP.md §51.27; START-6): how far this computer's clock is off
// api's, from the Dates of the answers its hosted networks already got, with no request made for it (sidecar_clock.go).
// ur daemon installs it as the device's DeviceClockSkewSource (device_clock.go), so `ur status` and an MCP answer name
// a wrong clock with the words the apps use, instead of a platform that can't be reached.

package sidecar

// The skew of this device's clock against api's: unknown before any hosted network's api answered with a Date.
func (self *Daemon) DeviceClockSkew() DeviceClockSkew {
	apis := []*SidecarApi{}
	for _, network := range self.Sidecars() {
		apis = append(apis, network.Sidecar.sidecarApi)
	}
	return deviceClockSkewOfApis(apis, self.settings.Local.ClockSkewThreshold)
}
