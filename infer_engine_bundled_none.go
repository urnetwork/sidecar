//go:build !ur_engine && !darwin && !(android && cgo && (arm64 || amd64)) && !ios_extension && !sidecar_http

package sidecar

// None: the Linux and Windows apps run their engine in ur-engine, and no other platform has one.
func newInferBundledBackend() inferEngineBackend {
	return nil
}
