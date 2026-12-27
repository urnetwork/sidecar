//go:build !ur_engine && !darwin && !(android && cgo && (arm64 || amd64)) && !ios_extension && !sidecar_http

package sidecar

// None: on Linux and Windows the check runs in ur-engine, and no other platform's app carries a runtime.
func safetyBundledOpen(apiBaseAddress uintptr) func(path string) (*ortLibrary, error) {
	return nil
}
