//go:build sidecar_testhooks && !ios_extension && !sidecar_http

package sidecar

// The registered device half of provider, for a test that holds a stand-in provider to it.
func InferRegisteredProviderHalfForTest(provider string, settings *InferSettings) (InferProviderHalf, error) {
	return inferProviderHalfFor(provider, settings)
}
