//go:build linux && ur_enclave && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

// Only the enclave's own system, whose container is a real namespace,
// takes commands in a release.
func (self *EnclaveSshBinding) InstallCommands(container *EnclaveContainer, mark func()) error {
	if container == nil {
		return ErrSshCommandRefused
	}
	if _, ok := container.system.(*enclaveContainerLinuxSystem); !ok {
		return ErrSshCommandRefused
	}
	return self.installCommands(container, mark)
}
