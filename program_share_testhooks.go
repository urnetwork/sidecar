//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !sidecar_page && !ios_extension

package sidecar

// Ends the server and takes it off this Sidecar, as the daemon's stop does with every component, so a test can serve
// the shares again on the same device.
func (self *Sidecar) StopProgramSharesForTest(server *ProgramShareServer) bool {
	return self.removeComponent(server)
}
