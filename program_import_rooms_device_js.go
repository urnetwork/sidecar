//go:build !ios_extension && !sidecar_http && js && !sidecar_page

package sidecar

// The website's small core hosts no import.
func programImportRoomsAround(device *Sidecar, source EnclaveProvisionSource) (EnclaveProvisionSource, error) {
	return source, nil
}

// Nor does a message here start one.
func newHarnessImportWakes(harness *Harness) *harnessImportWakes { return nil }
