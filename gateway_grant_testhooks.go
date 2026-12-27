//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

// Ages this device's gateway tokens by a test's clock, over the grants its file already holds, so an hour passes for
// them alone: the device's own sessions stay on its clock, as the services they are checked by do.
func (self *Sidecar) InstallGatewayClockForTest(clock Clock) error {
	return self.installComputeComponentForTest(gatewayGrantsComponent, newSidecarGatewayGrants(self, clock))
}
