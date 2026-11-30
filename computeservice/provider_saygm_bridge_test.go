package computeservice

// The bridge SayGM's external tests (provider_saygm_test.go) reach its adapter through.

// SayGM's adapter over args and settings, built whether or not its calls can settle, which the registry's constructor
// holds.
func NewSaygmProviderForTest(args *ComputeProviderArgs, settings *ComputeSaygmSettings) (ComputeProvider, error) {
	provider, err := newSaygmProvider(args, settings)
	if err != nil {
		return nil, err
	}
	return provider, nil
}
