//go:build (!linux || android) && !ios_extension && !sidecar_http

package sidecar

// Only the Linux enclave runtime exposes the agents' container root.
func newHarnessJobPipe(root harnessJobRoot, cores int) (harnessJobPipe, error) {
	return nil, ErrHarnessContainerUnavailable
}
