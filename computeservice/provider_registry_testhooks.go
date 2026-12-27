//go:build sidecar_testhooks

// The registry's sidecar_testhooks seam (CTEST-M12-01): a test outside this package gives a registry its own adapter in
// the place of a registered one, so a deployment's settings, the provider's compute_provider row and the hourly read's
// checks and stores still stand in front of it. A seller whose release adapter's catalog read is still refused, as
// Chutes' is until a capture confirms its names, lists its models to compute_provider_prices this way. Only the sidecar_testhooks build has it, and make check
// fails a release leg built with that tag.

package computeservice

import (
	"fmt"
	"maps"
)

// Sets adapters on args, for NewComputeProviderRegistry to read: each constructor builds its provider's adapter in the
// place of the registered one, every other provider keeping its own. An error, args unchanged, for a provider no
// adapter reaches or a nil constructor.
func SetComputeProviderRegistryTestAdapters(args *ComputeProviderRegistryArgs, adapters map[ComputeProviderId]ComputeProviderConstructor) error {
	if args == nil || len(adapters) == 0 {
		return fmt.Errorf("compute provider registry test adapters: nothing to set")
	}
	left := maps.Clone(adapters)
	for id, construct := range adapters {
		if kind, known := ComputeProviderKindOf(id); !known || computeProviderKindAdapterless(kind) || construct == nil {
			return fmt.Errorf("compute provider registry test adapters: %q is no provider with an adapter to build", id)
		}
	}
	registrations := []*computeProviderRegistration{}
	for _, registration := range computeProviderRegistrations {
		if construct, given := left[registration.id]; given {
			registration = &computeProviderRegistration{id: registration.id, construct: construct}
			delete(left, registration.id)
		}
		registrations = append(registrations, registration)
	}
	// a provider this build knows and registers no adapter for
	for id, construct := range left {
		registrations = append(registrations, &computeProviderRegistration{id: id, construct: construct})
	}
	args.testRegistrations = registrations
	return nil
}
