//go:build ur_engine && !ios_extension && !sidecar_http

package sidecar

// Registers the classify methods in the helper's registry, over the binding (infer_engine_classify_ort.go).
func init() {
	classify := newInferEngineClassify(ortOpenLibrary, DefaultSafetySettings())
	for name, method := range classify.methods() {
		registerInferEngineMethod(name, method)
	}
}
