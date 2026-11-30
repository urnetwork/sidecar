//go:build !ios_extension && !sidecar_http

package sidecar

// The bridge the providers' halves' external tests (infer_provider_engy_test.go, infer_provider_saygm_test.go) reach
// the halves through, since they run on computetest's fakes and so cannot live in this package.

// The half this build registers for provider, as a Sidecar's direct path takes it.
func InferProviderHalfForTest(provider string, settings *InferSettings) (InferProviderHalf, error) {
	return inferProviderHalfFor(provider, settings)
}

// The registered constructor of provider's half, to plant in a direct path a test builds; nil for a slug with none.
func InferProviderHalfConstructorForTest(provider string) InferProviderHalfConstructor {
	return inferProviderHalfRegistrations[provider]
}

// engy's half over settings a test sets.
func NewInferProviderEngyForTest(openAi *InferProviderOpenAiSettings, engy *InferEngySettings) (InferProviderHalf, error) {
	half, err := newInferProviderEngy(openAi, engy)
	if err != nil {
		return nil, err
	}
	return half, nil
}

// SayGM's half over settings a test sets.
func NewInferProviderSaygmForTest(openAi *InferProviderOpenAiSettings, saygm *InferSaygmSettings) (InferProviderHalf, error) {
	half, err := newInferProviderSaygm(openAi, saygm)
	if err != nil {
		return nil, err
	}
	return half, nil
}

// The provider's parameter for call's effort by half's table, as the direct path maps it.
func InferProviderEffortForTest(half InferProviderHalf, call *InferCall) (string, error) {
	return inferProviderEffort(half, call)
}
