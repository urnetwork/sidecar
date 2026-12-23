//go:build !ios_extension && !sidecar_http && js

package sidecar

// A page hosts no import: its person's other devices do.
func programImportRoomsAround(device *Sidecar, source EnclaveProvisionSource) (EnclaveProvisionSource, error) {
	return source, nil
}

// Nor does a message of a page's own start one.
func newHarnessImportWakes(harness *Harness) *harnessImportWakes { return nil }
