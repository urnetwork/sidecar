//go:build ios_extension || sidecar_http

package sidecar

// Reading the config's head is not built here, and nothing on these legs shows a device's name.
func (self *Sidecar) deviceNames() map[Id]string {
	return nil
}
