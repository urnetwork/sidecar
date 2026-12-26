//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// Local CL5 and TEE-6 fixtures. The real wizard plans against the
// isolated adapter without using a cloud account or starting a stack.
package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Only substitute prices. Retain the adapter's own shape and disk.
type testCloudRegionPrices struct {
	*testCloudAdapter
	prices map[string]int64
}

// Return the configured list price for the region, or an unavailable plan.
func (self *testCloudRegionPrices) Plan(ctx context.Context, args *CloudPlanArgs) (*CloudPlan, error) {
	plan, err := self.testCloudAdapter.Plan(ctx, args)
	if err != nil {
		return nil, err
	}
	plan.Price.VmNanoUsdPerHour = self.prices[args.Region]
	return plan, nil
}

// The lowest price alone cannot choose a region. A disclosed own-cloud
// quote can appear alongside a brokered offer but neither is selected.
func TestEnclaveHolderCloudRegions(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	adapter := &testCloudRegionPrices{testCloudAdapter: world.adapter, prices: map[string]int64{"us-central1": 16_000_000, "europe-west3": 18_000_000, "europe-west4": 17_000_000}}
	world.rebuild(t, adapter)
	world.releaseEnclaves()
	ask := CloudPlanArgs{Cloud: CloudGcp, Kind: CloudKindAgentsEnclave, Shape: "cpu-2"}
	active := true
	latency := map[string]time.Duration{"us-central1": 51 * time.Millisecond, "europe-west3": 38 * time.Millisecond, "europe-west4": 50 * time.Millisecond}
	observe := func(ctx context.Context, p CloudPlan) *cloudRegionObservation {
		return &cloudRegionObservation{account: "personal", label: ComputeLabelAp, roundTrip: latency[p.Region], current: func() bool { return active }}
	}
	rows, pick, err := world.wizard.compareEnclaveRegions(t.Context(), ask, "personal", observe)
	if err != nil || len(rows) != 3 || rows[0].plan.Region != "us-central1" || pick == nil || pick.plan.Region != "europe-west4" ||
		pick.hour != 18_000_000 || pick.holder != "Google Cloud" || pick.label != ComputeLabelAp {
		t.Fatal(rows, pick, err)
	}
	catalog := []*EnclaveShape{{Provider: "hippius", ShapeId: "cpu-2", HourNanoUsd: 12_000_000, Label: "AP", RegionClaim: "Finland"}}
	choices, err := enclaveProviderComparison(ask.Kind, "cpu-2", catalog, rows)
	if err != nil || len(choices) != 4 || choices[0].ownCloud || choices[0].holder != "anonymous holder" || !choices[1].ownCloud || choices[1].holder != "Google Cloud" {
		t.Fatal(choices, err)
	}
	if _, _, err := world.wizard.compareEnclaveRegions(t.Context(), ask, "other", observe); !errors.Is(err, ErrCloudEnclaveEvidence) {
		t.Fatal("other account", err)
	}
	for region := range latency {
		latency[region] = 51 * time.Millisecond
	}
	if _, pick, err := world.wizard.compareEnclaveRegions(t.Context(), ask, "personal", observe); err != nil || pick != nil {
		t.Fatal("default beyond 50 ms", pick, err)
	}
	if _, err := enclaveProviderComparison(CloudKindIndexerEnclave, "cpu-2", nil, rows); !errors.Is(err, ErrEnclaveShapeUnoffered) {
		t.Fatal("wrong cloud role", err)
	}
	if _, err := enclaveProviderComparison(ask.Kind, "cpu-2", []*EnclaveShape{nil}, rows); !errors.Is(err, ErrEnclaveShapeUnoffered) {
		t.Fatal("malformed comparison", err)
	}
	active = false
	if choices, err := enclaveProviderComparison(ask.Kind, "cpu-2", catalog, rows); err != nil || len(choices) != 1 || choices[0].ownCloud {
		t.Fatal("stale cloud", choices, err)
	}
	if _, _, err := world.wizard.compareEnclaveRegions(t.Context(), ask, "personal", observe); !errors.Is(err, ErrCloudEnclaveEvidence) {
		t.Fatal("stale proof", err)
	}
	active = true
	clear(latency)
	if _, _, err := world.wizard.compareEnclaveRegions(t.Context(), ask, "personal", observe); !errors.Is(err, ErrCloudEnclaveEvidence) {
		t.Fatal("unmeasured prices", err)
	}
}

// These are expected labels after a policy check, never permission
// derived from a family name. A changed family or label is refused.
func TestEnclaveHolderCloudLabels(t *testing.T) {
	tests := []struct {
		cloud, machine string
		label          ComputeLabel
		name           string
	}{
		{cloud: CloudGcp, machine: "c3-standard-4", label: ComputeLabelA1, name: "Google Cloud"},
		{cloud: CloudGcp, machine: "n2d-standard-4", label: ComputeLabelAp, name: "Google Cloud"},
		{cloud: CloudAws, machine: "m6a.large", label: ComputeLabelAp, name: "AWS"},
		{cloud: CloudAws, machine: "m6a.large", label: ComputeLabelA1},
		{cloud: CloudGcp, machine: "n2d-standard-4", label: ComputeLabelA1},
		{cloud: CloudGcp, machine: "unknown", label: ComputeLabelA1},
	}
	for _, tc := range tests {
		name, line, ok := cloudRegionDisclosure(tc.cloud, tc.machine, tc.label)
		if name != tc.name || ok != (tc.name != "") || ok != (line != "") {
			t.Fatal(tc, name, line)
		}
	}
}
