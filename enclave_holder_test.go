//go:build !ios_extension && !sidecar_http && !js

// CO-116 selection controls on the real synthetic kind 19 launcher.
package sidecar

import (
	"errors"
	"strings"
	"testing"
)

// Do not sort by hardware preference ahead of price, expose the same
// provider's quote twice or interpret an offer as a placement proof.
func TestEnclaveHolderPricedOffers(t *testing.T) {
	catalog := []*EnclaveShape{
		{Provider: "legacy", ShapeId: "cpu-1", Cpu: ComputePolicyCpuSnp, Label: "AP"},
		{Provider: "other", ShapeId: "cpu-1", Cpu: ComputePolicyCpuSnp, Label: "AP", HourNanoUsd: 7_000_000},
		{Provider: "first", ShapeId: "cpu-1", Cpu: ComputePolicyCpuTdx, Label: "A1", HourNanoUsd: 6_000_000, RegionClaim: "Finland"},
		{Provider: "equal", ShapeId: "cpu-1", Cpu: ComputePolicyCpuSnp, Label: "AP", HourNanoUsd: 6_000_000},
	}
	machines, err := EnclaveMachinesInOrder(catalog)
	if err != nil || machines[0].Provider != "legacy" || machines[1].Provider != "other" || machines[2].Provider != "equal" || machines[3].Provider != "first" {
		t.Fatal("changed the raw CPU listing", machines, err)
	}
	ordered, err := EnclaveOffersForShape(catalog, "cpu-1")
	if err != nil || len(ordered) != len(catalog)-1 {
		t.Fatal(ordered, err)
	}
	for i, src := range []int{3, 2, 1} {
		if *ordered[i] != *catalog[src] || ordered[i] == catalog[src] {
			t.Fatal("changed or aliased the seller offer", i)
		}
	}
	line := EnclaveHolderNotice(ordered[1].Provider, ordered[1].RegionClaim, "indexer")
	for _, need := range []string{"anonymous holder", "seller says it’s in Finland", "everything your devices hold", "every member’s mail"} {
		if !strings.Contains(line, need) {
			t.Fatal(line)
		}
	}
	if strings.Contains(line, "custodian") || EnclaveHolderNotice(EnclaveProviderCathedral, "Finland", "") != EnclaveCathedralBadge {
		t.Fatal("invented assurance")
	}
	for _, invalid := range []string{"Finland\nnew", "Finland\u202e", "custodian: cloud", " ", strings.Repeat("A", DefaultInferSettings().NameMaxByteCount+1)} {
		catalog[2].RegionClaim = invalid
		if _, err := EnclaveMachinesInOrder(catalog); !errors.Is(err, ErrEnclaveShapeUnoffered) {
			t.Fatal("bad claim passed", invalid, err)
		}
	}
	catalog[2].RegionClaim = ""
	if _, err := EnclaveMachinesInOrder(append(catalog, catalog[2])); !errors.Is(err, ErrEnclaveShapeUnoffered) {
		t.Fatal("ambiguous catalog accepted", err)
	}
	catalog[2].HourNanoUsd = -1
	if _, err := EnclaveMachinesInOrder(catalog); !errors.Is(err, ErrEnclaveShapeUnoffered) {
		t.Fatal("negative price accepted", err)
	}
}

// No seller default. If even a display claim changes, the decision must
// return to the reviewer before the existing signed effect gate.
func TestEnclaveHolderExplicitChoice(t *testing.T) {
	f := newTestEnclaveLaunch(t, false)
	spec := EnclaveLaunchSpec{Name: "studio", Shape: "cpu-1"}
	if _, err := f.launch.Plan(t.Context(), spec); !errors.Is(err, ErrEnclaveLaunchChanged) {
		t.Fatal("default seller", err)
	}
	spec.Provider = EnclaveProviderCathedral
	f.quote.RegionClaim = "Finland"
	plan, err := f.launch.Plan(t.Context(), spec)
	if err != nil || plan.RegionClaim != f.quote.RegionClaim {
		t.Fatal(plan, err)
	}
	f.quote.RegionClaim = "Norway"
	if err := f.launch.Launch(t.Context(), spec, *plan, SidecarActConfirmed); !errors.Is(err, ErrEnclaveLaunchChanged) || f.request != nil || f.done != nil {
		t.Fatal("claim change was ignored", err)
	}
}
