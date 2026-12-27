//go:build (ur_engine || darwin || (android && cgo && (arm64 || amd64))) && !ios_extension && !sidecar_http

package sidecar

// How an app's build opens the ONNX Runtime it carries (infer_engine_classify_ort.go): the library at path, or the one
// linked into the app, by its OrtGetApiBase's address.
func safetyBundledOpen(apiBaseAddress uintptr) func(path string) (*ortLibrary, error) {
	if apiBaseAddress != 0 {
		return func(string) (*ortLibrary, error) { return ortLibraryAt(apiBaseAddress) }
	}
	return ortOpenLibrary
}
