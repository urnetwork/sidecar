//go:build sidecar_testhooks

package computeservice

import (
	"context"
	"errors"
	"testing"
)

// A catalog only the given adapter answers.
type testGivenAdapter struct {
	ComputeProviderBase
	catalog *ComputeProviderCatalog
}

// The seller's own list.
func (self *testGivenAdapter) Catalog(ctx context.Context) (*ComputeProviderCatalog, error) {
	return self.catalog, nil
}

// Every status gated, as an operator's passed gates leave them.
type testGatedStatuses struct{}

// See computeProviderStatusSource.
func (testGatedStatuses) Statuses(ctx context.Context) (map[ComputeProviderId]ComputeProviderStatus, error) {
	return map[ComputeProviderId]ComputeProviderStatus{ComputeProviderIdChutes: ComputeProviderStatusGated}, nil
}

// A given adapter answers in the registered one's place, only where the deployment enables its provider, and what no
// adapter reaches is refused.
func TestComputeProviderRegistryTestAdapters(t *testing.T) {
	list := &ComputeProviderCatalog{Provider: ComputeProviderIdChutes, GammaNanoUsd: 1_000_000_000}
	given := map[ComputeProviderId]ComputeProviderConstructor{
		ComputeProviderIdChutes: func(args *ComputeProviderArgs) (ComputeProvider, error) {
			return &testGivenAdapter{ComputeProviderBase: ComputeProviderBase{ProviderId: args.Id}, catalog: list}, nil
		},
	}
	for _, enabled := range []bool{true, false} {
		settings := DefaultComputeProviderSettings()
		settings.Environment = "local"
		if enabled {
			settings.ProviderEnvironments[ComputeProviderIdChutes] = []string{"local"}
		}
		args := &ComputeProviderRegistryArgs{Settings: settings, testStatuses: testGatedStatuses{}}
		if err := SetComputeProviderRegistryTestAdapters(args, given); err != nil {
			t.Fatal(err)
		}
		registry, err := NewComputeProviderRegistry(args)
		if err != nil {
			t.Fatal(err)
		}
		adapter, err := registry.Enabled(t.Context(), ComputeProviderIdChutes)
		if !enabled {
			if !errors.Is(err, ErrComputeProviderDisabled) {
				t.Fatalf("a provider the deployment does not enable answered %v, %v", adapter, err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if read, err := adapter.Catalog(t.Context()); err != nil || read != list {
			t.Fatalf("the given adapter's catalog: %v, %v", read, err)
		}
	}
	for label, adapters := range map[string]map[ComputeProviderId]ComputeProviderConstructor{
		"none":           nil,
		"unknown":        {"nobody": given[ComputeProviderIdChutes]},
		"no constructor": {ComputeProviderIdChutes: nil},
	} {
		if err := SetComputeProviderRegistryTestAdapters(&ComputeProviderRegistryArgs{}, adapters); err == nil {
			t.Errorf("%s: taken", label)
		}
	}
}
