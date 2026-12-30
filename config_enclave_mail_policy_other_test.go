//go:build sidecar_http || ios_extension

package sidecar

// The page Worker and the iOS extension serve no MTA-STS name and have no rule for it.
func (self *testMailEnclaveNet) expectMailPolicy(label string, device testConfigDevice, holds bool) {}
