//go:build !ios_extension && !sidecar_http && !js

package sidecar

// What a phone's storage screen says of its recovery code.

import (
	"crypto/sha256"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The storage screen of a phone says whether the member's recovery code opens its island once the phone comes back
// from its OS backup (§5.4's BackupRecovery; HOME-11): on the phone that is admitted there, once the wraps of the binding
// in the island's log stand in its store, since a backup taken before that opens with no code; and on the one that only
// came back with the island and names its member by its token, while a binding stands in the log.
func TestAPhonesIslandSaysWhetherTheRecoveryCodeOpensIt(t *testing.T) {
	// admitted through the log before the device keeps an island of its own, whose log no test serves here
	open := func(admitted bool) (*recoverTestWorld, *Sidecar) {
		t.Helper()
		world := newRecoverTestWorld(t, false)
		if admitted {
			world.mustRecover(SidecarRecoveryAnchored)
		}
		if (world.row() != nil) != admitted {
			t.Fatalf("the phone's admission: %v", world.row())
		}
		world.sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
		return world, world.sidecar
	}
	opens := func(what string, phone *Sidecar, want bool) {
		t.Helper()
		if state := phone.StorageStatus(); state.Mode != string(StorageModeIsland) || !state.HolderThis || !state.Backup || state.BackupRecovery != want {
			t.Errorf("%s: %+v", what, state)
		}
	}
	// the keys of a phone that is admitted are there, whether or not a code opens its backup
	missing := func(what string, phone *Sidecar, want bool) {
		t.Helper()
		if phone.StorageKeysMissing() != want {
			t.Errorf("%s the storage came back without its keys: %t", what, !want)
		}
	}

	_, phone := open(false)
	if state := phone.StorageStatus(); !sidecarPhoneLeg && (state.Mode != string(StorageModeIsland) || state.Backup || state.BackupRecovery) {
		t.Fatalf("a desktop's island rides a phone's backup: %+v", state)
	}
	phone.storage.phoneHost = true
	opens("before its admission", phone, true)
	missing("before its admission", phone, true)
	admittedWorld, admitted := open(true)
	admitted.storage.phoneHost = true
	opens("once it is admitted, with the code's wraps still to be written", admitted, false)
	raised := recordStorageEvents(admitted)
	admittedWorld.groups.wrapped = admittedWorld.net.log.State().Member(admittedWorld.memberId).GetRecoveryKeySha256()
	admitted.recoveryOpensChanged()
	opens("once the code's wraps stand", admitted, true)
	missing("once it is admitted", admitted, false)
	if events := raised.list(); len(events) == 0 || !events[len(events)-1].BackupRecovery {
		t.Errorf("an open storage screen does not hear that the wraps stand: %d events", len(events))
	}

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

// The recovering device's authority, handing the test the functions that hear its entries.
type testRecoveryEntryAuthority struct {
	*recoverTestAuthority
	callbacks []SidecarAuthorityEntryFunction
}

// Keeps callback for the test, which delivers the entries.
func (self *testRecoveryEntryAuthority) AddEntryCallback(callback SidecarAuthorityEntryFunction) func() {
	self.callbacks = append(self.callbacks, callback)
	return func() {}
}

// A member makes their first recovery code while the phone's storage screen is open: the entry that binds it raises the
// storage state again, which now says that the code opens the island. The screen kept its warning until something else moved.
func TestAPhonesOpenStorageScreenHearsANewRecoveryCode(t *testing.T) {
	world := newRecoverTestWorld(t, false)
	memberId, laptop := world.net.consentedMember("a member with no code yet")
	byJwt := testClientJwt(`{"network_id":"` + world.net.networkId.String() + `","client_id":"` + testConfigId("recovering client").String() +
		`","user_id":"` + memberId.String() + `"}`)
	if err := persistSidecarByJwt(world.sidecar.currentCoreSecrets(), byJwt); err != nil {
		t.Fatal(err)
	}
	phone := world.sidecar
	phone.storage.phoneHost = true
	phone.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	authority := &testRecoveryEntryAuthority{recoverTestAuthority: world.authority}
	t.Cleanup(phone.InstallAuthority(authority))
	if state := phone.StorageStatus(); state.Mode != string(StorageModeIsland) || !state.Backup || state.BackupRecovery {
		t.Fatalf("before the code: %+v", state)
	}
	raised := recordStorageEvents(phone)
	world.memberId, world.laptop = memberId, laptop
	genesisSha256 := sha256.Sum256(world.net.signedGenesis)
	world.bind(recoverTestWords(t, 0x60), genesisSha256[:])
	entry := &SidecarAuthorityEntry{
		Pin: authority.Pin(), TimeMs: world.net.timeMs, Kind: bridge.AuthEntryKindStatement, Applied: true,
		Effects: []*SidecarAuthorityEffect{{Type: bridge.SignedType_SIGNED_RECOVERY_BIND}},
	}
	for _, callback := range authority.callbacks {
		callback(entry)
	}
	events := raised.list()
	if len(events) == 0 || !events[len(events)-1].BackupRecovery {
		t.Errorf("the code's entry raised %d storage states, the last %+v", len(events), phone.StorageStatus())
	}
}
