//go:build (ur_engine || darwin || (android && cgo && (arm64 || amd64))) && !ios_extension && !sidecar_http

package sidecar

// LiteRT-LM through the binding, where an app's build has it (infer_engine_litert.go).
func newInferBundledBackend() inferEngineBackend {
	return newInferEngineLiteRt()
}
