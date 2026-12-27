//go:build !js && (!ios || macos) && !android && !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"testing"
)

// A free network keeps its log, so no cloud computer of ours is listed, reviewed or started for it, before any seller
// is asked, and the reason reaches a client of the daemon (owner decision 1213). Once its storage is with us it can.
func TestEnclaveNoRoomForANetworkWithItsOwnLog(t *testing.T) {
	test := newTestEnclaveLaunch(t, true)
	own := true
	test.launch.ownStorage = func() bool { return own }
	spec := EnclaveLaunchSpec{Provider: EnclaveProviderCathedral, Name: "studio", Shape: "cpu-1", Role: "agents"}
	refused := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, ErrEnclaveOwnStorage) {
			t.Fatalf("%s: %v", what, err)
		}
	}
	_, err := test.launch.Machines(t.Context())
	refused("the list", err)
	_, err = test.launch.IndexerShape(t.Context())
	refused("the mail's machine", err)
	review, err := test.launch.Plan(t.Context(), spec)
	refused("a review", err)
	if review != nil {
		t.Fatal("a refused review has terms")
	}
	_, err = test.launch.AgainOffer(t.Context())
	refused("one more", err)
	data := newDaemonRpcErrorData(err)
	if data == nil || data.Reason != DaemonReasonOwnStorage || !errors.Is(&DaemonRpcError{Message: err.Error(), Data: data}, ErrEnclaveOwnStorage) {
		t.Fatalf("a client of the daemon reads %+v", data)
	}
	own = false
	if review, err = test.launch.Plan(t.Context(), spec); err != nil {
		t.Fatalf("a hosted network: %v", err)
	}
	// moved home between the review and the start
	own = true
	refused("a start", test.launch.recheck(t.Context(), spec, *review))
}

// Only api's own answer says where the log is: nothing is refused before it, and a hosted network isn't.
func TestEnclaveOwnStorageFollowsTheLimits(t *testing.T) {
	device := newSidecarBase(nil, cheapKeychainSettings())
	networkId := testConfigId("network")
	device.networkId = &networkId
	if device.enclaveOwnStorage() {
		t.Fatal("refused before an answer")
	}
	for _, own := range []bool{true, false} {
		hosted := !own
		device.storage.limits.limits, device.storage.limits.networkId = &QuotaLimits{Tier: storageTierCommunity, StorageHosted: &hosted}, &networkId
		if device.enclaveOwnStorage() != own {
			t.Fatalf("own storage %v reads otherwise", own)
		}
	}
}
