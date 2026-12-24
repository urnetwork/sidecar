//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The evidence of the launch host a daemon runs, over its own enrollment and the config it follows (§11.7).
package sidecar

import (
	"testing"
)

// The product's launch host answers for its device from the state its daemon verified: always on only while the unit
// says so, and only for the network it is in.
func TestEnclaveKeeperHostOfADaemon(t *testing.T) {
	registerTestConfigAclCompiler(t)
	world, _ := newTestDaemonApprovalSettingsWorld(t, `{"version":1}`)
	store, err := world.core.EnclaveSettingsStore()
	if err != nil {
		t.Fatal(err)
	}
	state, err := world.core.verifiedConfigState()
	if err != nil {
		t.Fatal(err)
	}
	var host EnclaveLaunchHost = &EnclaveProvisioner{device: world.core}
	verifier, ok := host.(EnclaveKeeperVerifier)
	if !ok {
		t.Fatal("the product's launch host knows nothing of keepers")
	}
	networkId, here := state.NetworkId(), world.core.Identity().SidecarId
	for _, alwaysOn := range []bool{false, true} {
		store.settings.AlwaysOn = alwaysOn
		seen, err := verifier.ObserveEnclaveKeeper(t.Context(), networkId, here)
		if err != nil || *seen != (EnclaveKeeperDevice{NetworkId: networkId, DeviceId: here, AlwaysOn: alwaysOn, Daemon: alwaysOn}) {
			t.Fatalf("a daemon whose unit runs it %t: %+v, %v", alwaysOn, seen, err)
		}
	}
	other := testConfigId("another network")
	if seen, err := verifier.ObserveEnclaveKeeper(t.Context(), other, here); err == nil {
		t.Fatalf("answered for another network: %+v", seen)
	}
	if ledger, ok := host.(EnclaveKeeperLedger); !ok {
		t.Fatal("the product's launch host knows nothing of an enclave's month")
	} else if _, known := ledger.EnclaveCommitment(t.Context(), other, testConfigId("enclave")); known {
		t.Fatal("another network's month is known")
	}
}
