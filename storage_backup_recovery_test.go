//go:build !ios_extension && !sidecar_http && !js

package sidecar

// What a phone's storage screen says of its recovery code.

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The storage screen of a phone says whether the member's recovery code opens its island once the phone comes back
// from its OS backup (§5.4's BackupRecovery; HOME-11): while a binding of the member stands in the island's log, on the
// phone that is admitted there and on the one that only came back with the island and names its member by its token.
func TestAPhonesIslandSaysWhetherTheRecoveryCodeOpensIt(t *testing.T) {
	// admitted through the log before the device keeps an island of its own, whose log no test serves here
	open := func(admitted bool) *Sidecar {
		t.Helper()
		world := newRecoverTestWorld(t, false)
		if admitted {
			world.mustRecover(SidecarRecoveryAnchored)
		}
		if (world.row() != nil) != admitted {
			t.Fatalf("the phone's admission: %v", world.row())
		}
		world.sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
		return world.sidecar
	}
	opens := func(what string, phone *Sidecar, want bool) {
		t.Helper()
		if state := phone.StorageStatus(); state.Mode != string(StorageModeIsland) || !state.HolderThis || !state.Backup || state.BackupRecovery != want {
			t.Errorf("%s: %+v", what, state)
		}
	}

	phone := open(false)
	if state := phone.StorageStatus(); !sidecarPhoneLeg && (state.Mode != string(StorageModeIsland) || state.Backup || state.BackupRecovery) {
		t.Fatalf("a desktop's island rides a phone's backup: %+v", state)
	}
	phone.storage.phoneHost = true
	opens("before its admission", phone, true)
	admitted := open(true)
	admitted.storage.phoneHost = true
	opens("once it is admitted", admitted, true)

	// another member's phone, whose member bound no code
	world := newRecoverTestWorld(t, false)
	other := testClientJwt(`{"network_id":"` + world.net.networkId.String() + `","client_id":"` + testConfigId("recovering client").String() +
		`","user_id":"` + testConfigId("a member with no code").String() + `"}`)
	if err := persistSidecarByJwt(world.sidecar.currentCoreSecrets(), other); err != nil {
		t.Fatal(err)
	}
	world.sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	world.sidecar.storage.phoneHost = true
	opens("a member with no code", world.sidecar, false)
}

// The storage event carries the change as the code's binding lands, so an open storage screen follows it.
func TestAPhonesStorageScreenFollowsTheRecoveryBinding(t *testing.T) {
	for _, c := range []struct {
		what  string
		entry *SidecarAuthorityEntry
		moves bool
	}{
		{what: "a first code", entry: &SidecarAuthorityEntry{Effects: []*SidecarAuthorityEffect{{Type: bridge.SignedType_SIGNED_RECOVERY_BIND}}}, moves: true},
		{what: "a new code", entry: &SidecarAuthorityEntry{Effects: []*SidecarAuthorityEffect{{Type: bridge.SignedType_SIGNED_RECOVERY_REBIND}}}, moves: true},
		{what: "a voided code", entry: &SidecarAuthorityEntry{VoidedBindings: []SidecarVoidedBinding{{}}}, moves: true},
		{what: "another statement", entry: &SidecarAuthorityEntry{Effects: []*SidecarAuthorityEffect{{Type: bridge.SignedType_SIGNED_SIDECAR_ADMIT}}}},
	} {
		if moved := sidecarRecoveryBindingMoved(c.entry); moved != c.moves {
			t.Errorf("%s moves the binding: %t", c.what, moved)
		}
	}
}
