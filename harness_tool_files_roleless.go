//go:build linux && ur_enclave && !sidecar_testhooks && !ios_extension && !sidecar_http && !android && !sdk_mobile_bind

package sidecar

// An enclave's agents work in its container's own files or not at all.
func harnessRolelessWorkspace(*harnessWorkspaceArgs) (*harnessWorkspace, error) {
	return nil, ErrHarnessContainerUnavailable
}
