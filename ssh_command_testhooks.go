//go:build linux && sidecar_testhooks && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import "testing"

// Installs the guest's command handling over a container whose system is a
// test's own, which a release refuses. The checks of the binding, the
// session and the command, and what runs it, stay as shipped.
func (self *EnclaveSshBinding) InstallCommandsForTest(container *EnclaveContainer, mark func()) error {
	if !testing.Testing() {
		panic("InstallCommandsForTest runs only in a test binary")
	}
	return self.installCommands(container, mark)
}
