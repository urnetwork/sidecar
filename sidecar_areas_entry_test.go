//go:build !ios_extension && !sidecar_http

package sidecar

// A registry entry that constructed component under name.
func testAreasEntry(name string, component any) *sidecarComputeEntry {
	return &sidecarComputeEntry{registration: &sidecarComputeRegistration{name: name}, component: component}
}
