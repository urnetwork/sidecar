//go:build !sidecar_http && !ios_extension

package sidecar

import "time"

// Whether the device may have the MTA-STS name of the network's mail, on the legs that serve it (acl_mail.go).
func (self *testMailEnclaveNet) expectMailPolicy(label string, device testConfigDevice, holds bool) {
	self.t.Helper()
	if got := self.acl().mayReceiveMailPolicy(self.log.State().NetworkId(), device.sidecarId, time.UnixMilli(self.timeMs)); got != holds {
		self.t.Errorf("%s: may have the MTA-STS name %t, want %t", label, got, holds)
	}
}
