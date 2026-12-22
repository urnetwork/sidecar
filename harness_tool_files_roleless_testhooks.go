//go:build linux && sidecar_testhooks && !ios_extension && !sidecar_http && !android && !sdk_mobile_bind

package sidecar

// A test's container that only runs commands (SetContainerForTest) has no root
// to open, so its agents keep a private workspace beside it, as they do in the
// builds without an enclave's file tools. ServeEnclaveContainerForTest gives
// an agent the container's own files.
func harnessRolelessWorkspace(args *harnessWorkspaceArgs) (*harnessWorkspace, error) {
	return newHarnessWorkspace(args)
}
