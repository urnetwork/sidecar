//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The storage screen of a phone says whether the member's recovery code opens its island once the phone comes back
// from its OS backup (§5.4's BackupRecovery; HOME-11): while a binding of the member stands in the island's log, on the
// phone that is admitted there and on the one that only came back with the island and names its member by its token.
func TestAPhonesIslandSaysWhetherTheRecoveryCodeOpensIt(t *testing.T) {
	world := newRecoverTestWorld(t, false)
	phone := world.sidecar
	phone.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	if state := phone.StorageStatus(); !sidecarPhoneLeg && (state.Mode != string(StorageModeIsland) || state.Backup || state.BackupRecovery) {
		t.Fatalf("a desktop's island rides a phone's backup: %+v", state)
	}
	phone.storage.phoneHost = true

	opens := func(what string, want bool) {
		t.Helper()
		if state := phone.StorageStatus(); state.Mode != string(StorageModeIsland) || !state.HolderThis || !state.Backup || state.BackupRecovery != want {
			t.Errorf("%s: %+v", what, state)
		}
	}
	if world.row() != nil {
		t.Fatal("the restored phone is admitted")
	}
	opens("before its admission", true)
	world.mustRecover(SidecarRecoveryAnchored)
	opens("once it is admitted", true)

	// another member's phone, whose member bound no code
	secrets := phone.currentCoreSecrets()
	other := testClientJwt(`{"network_id":"` + world.net.networkId.String() + `","client_id":"` + testConfigId("recovering client").String() +
		`","user_id":"` + testConfigId("a member with no code").String() + `"}`)
	if err := persistSidecarByJwt(secrets, other); err != nil {
		t.Fatal(err)
	}
	phone.setIdentity(secrets, &SidecarIdentity{SidecarId: testConfigId("another phone"), NetworkId: world.net.networkId})
	opens("a member with no code", false)
	phone.InstallAuthority(world.authority)()
	opens("while no log is read", false)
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
