//go:build sidecar_testhooks

// The engine's sidecar_testhooks seam for computetest.Broker (CTEST-M12-01, DESIGN-COMPUTE §18): what a test outside
// this package plants behind the whole guard, which this package's own tests set through ComputeEngineDeps' unexported
// fields (engine_fixture_test.go). It sets a deps' handlers to the registered ones with a test's own over them by route
// name, the shape an area registers through registerComputeRoutes, a test's admission checks after the registered
// ones, compute_abuse_hold's and compute_catalog_version's stores in place of their tables, and the enclave routes'
// broker. Every step of the guard still runs in front of a planted handler: nothing here skips one. Only the
// sidecar_testhooks build has it, and make check fails a release leg built with that tag, so no shipped broker serves
// a planted handler.

package computeservice

import (
	"fmt"
	"maps"
	"slices"
)

// compute_abuse_hold's reader, as an admission takes it (abuse_hold.go).
type ComputeAbuseHoldStoreForTest = computeAbuseHoldStore

// compute_catalog_version's reader and writer, as the catalog takes it (broker_catalog.go).
type ComputeCatalogVersionStoreForTest = computeCatalogVersionStore

// What a test outside the package plants (see the file header). Each field left empty plants nothing.
type ComputeEngineTestDeps struct {
	// Handlers by design route name, each served in place of the registered handler of that name; every other route
	// keeps the registered one, or answers not_built.
	Handlers map[string]ComputeHandler
	// Checks run on every admission route after the registered ones.
	AdmissionChecks []ComputeAdmissionCheck
	// Adapters by provider, each built in place of the registered one for the registry the engine asks: a provider
	// whose release adapter is not built yet (provider_form_testhooks.go). The deployment's settings and its gate row
	// still say whether it serves.
	Adapters map[ComputeProviderId]ComputeProviderConstructor
	// compute_abuse_hold's rows in place of the table over the Env.
	AbuseHolds ComputeAbuseHoldStoreForTest
	// compute_catalog_version's rows in place of the table over the Env.
	CatalogVersions ComputeCatalogVersionStoreForTest
	// What §14.3's enclave routes serve: a broker the test built over its own provider, before a deployment installs
	// one (ComputeEnclaveInstallation).
	Enclaves *EnclaveBroker
}

// Sets test on deps, for NewComputeEngine to read: an error, deps unchanged, for a handler that names no design route
// or is nil, as registerComputeRoutes refuses the same.
func SetComputeEngineTestDeps(deps *ComputeEngineDeps, test *ComputeEngineTestDeps) error {
	if deps == nil || test == nil {
		return fmt.Errorf("compute engine test deps: nothing to set")
	}
	designNames := []string{}
	for _, route := range computeRouteDesign() {
		designNames = append(designNames, route.Name)
	}
	handlers := registeredComputeRouteHandlers()
	for name, handler := range test.Handlers {
		if !slices.Contains(designNames, name) {
			return fmt.Errorf("compute engine test deps: %q is not one of §14.3's routes", name)
		}
		if handler == nil {
			return fmt.Errorf("compute engine test deps: %q with no handler", name)
		}
		handlers[name] = handler
	}
	for _, check := range test.AdmissionChecks {
		if check == nil {
			return fmt.Errorf("compute engine test deps: a nil admission check")
		}
	}
	for id, construct := range test.Adapters {
		if _, known := ComputeProviderKindOf(id); !known || construct == nil {
			return fmt.Errorf("compute engine test deps: %q is no provider with an adapter to build", id)
		}
	}
	deps.testHandlers = handlers
	deps.testAdapters = maps.Clone(test.Adapters)
	deps.testAdmissionChecks = slices.Clone(test.AdmissionChecks)
	if test.AbuseHolds != nil {
		deps.testAbuseHoldStore = test.AbuseHolds
	}
	if test.CatalogVersions != nil {
		deps.testCatalogStore = test.CatalogVersions
	}
	if test.Enclaves != nil {
		deps.enclaves = test.Enclaves
	}
	return nil
}
