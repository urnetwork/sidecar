package computeservice

// The bridge the direct providers' external tests (provider_engy_test.go, provider_saygm_test.go) reach the adapters
// through, since they run on computetest's fakes, which import this package.

// engy's adapter over args and settings, as the registry's constructor builds it with the defaults.
func NewEngyProviderForTest(args *ComputeProviderArgs, settings *ComputeEngySettings) (ComputeProvider, error) {
	provider, err := newEngyProvider(args, settings)
	if err != nil {
		return nil, err
	}
	return provider, nil
}

// The constructor this build registers for id, nil for none.
func ComputeProviderConstructorForTest(id ComputeProviderId) ComputeProviderConstructor {
	for _, registration := range computeProviderRegistrations {
		if registration.id == id {
			return registration.construct
		}
	}
	return nil
}

// A registry over this build's registered adapters, reading statuses where it would read compute_provider.
func NewComputeProviderRegistryWithStatusesForTest(args *ComputeProviderRegistryArgs, statuses map[ComputeProviderId]ComputeProviderStatus) (*ComputeProviderRegistry, error) {
	source := &fakeComputeProviderStatuses{}
	source.set(statuses, nil)
	args.testStatuses = source
	return NewComputeProviderRegistry(args)
}

// What the hourly price read refuses a catalog for (computeProviderCheckCatalog).
func CheckComputeProviderCatalogForTest(id ComputeProviderId, catalog *ComputeProviderCatalog, settings *ComputeProviderSettings) error {
	return computeProviderCheckCatalog(id, catalog, settings)
}

// price nano-gamma at a gamma worth gammaNanoUsd, in nano-USD, as the catalog converts it (computeNanoGammaToNanoUsd).
func ComputeNanoGammaToNanoUsdForTest(nanoGamma int64, gammaNanoUsd int64) (int64, error) {
	return computeNanoGammaToNanoUsd(nanoGamma, gammaNanoUsd)
}
