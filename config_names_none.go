//go:build ios_extension || sidecar_http

package sidecar

import "github.com/urnetwork/sidecar/protocol/bridge"

// Reading the config's head is not built here, and nothing on these legs shows a device's name.
func (self *Sidecar) deviceNames() map[Id]string {
	return nil
}

// Nothing on these legs shows what let a device in.
func (self *Sidecar) deviceLetIns() func(row *bridge.SidecarRow) *DeviceLetIn {
	return func(row *bridge.SidecarRow) *DeviceLetIn { return nil }
}
