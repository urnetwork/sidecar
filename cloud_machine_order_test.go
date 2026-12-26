//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// The own-cloud wizard runs without a broker, ledger or payment reader.
package sidecar

import (
	"slices"
	"testing"
)

// A network that offers Intel and AMD retains both. The machine family,
// not its display name or the order of a map, picks the first group.
func TestWizardListsAmdFirst(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	offer := world.settings.Clouds[CloudGcp]
	offer.ShapeMachineTypes = map[string]string{
		"a": "c3-standard-4", "b": "n2d-standard-4", "c": "c4-standard-8", "d": "n2d-standard-8",
	}
	clouds := world.wizard.Clouds()
	if len(clouds) != 1 || !slices.Equal(clouds[0].Shapes, []string{"b", "d", "a", "c"}) {
		t.Fatalf("wizard machines %+v", clouds)
	}
	clouds[0].MachineTypes["b"] = "c3-standard-4"
	if offer.ShapeMachineTypes["b"] != "n2d-standard-4" {
		t.Fatal("a displayed offer changed the wizard")
	}
	for _, family := range []string{"c6a.large", "m6a.large", "r6a.large"} {
		if CloudEnclaveMachine(CloudAws, family) != "sev-snp" || CloudEnclaveMachine(CloudGcp, family) != "" {
			t.Fatal(family)
		}
	}
}

// The own-cloud adapter is reached without installing any compute service.
func TestEnclaveOwnCloudGoesOn(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	world.releaseEnclaves()
	plan, err := world.wizard.Plan(t.Context(), &CloudPlanArgs{Cloud: CloudGcp, Kind: CloudKindAgentsEnclave, Shape: "cpu-2", Region: "us-central1"})
	if err != nil || plan.MachineType != "n2d-standard-2" || plan.Price == nil {
		t.Fatal("customer-cloud plan", plan, err)
	}
}
