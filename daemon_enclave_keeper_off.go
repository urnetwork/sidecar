//go:build !js && !ios && !android && !sdk_mobile_bind && (ios_extension || sidecar_http || sidecar_page)

// The HTTP, extension and page legs cannot run daemon housekeeping.
package sidecar

// No local provider or component attaches on these legs.
func (self *Daemon) addEnclaveKeeperLocked(network Id, device *Sidecar) error {
	return nil
}
