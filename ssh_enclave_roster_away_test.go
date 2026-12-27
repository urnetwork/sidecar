//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

// The roster of a member's enclaves while the holder of their vault is away.

import (
	"context"
	"errors"
	"testing"
)

// A member's vault whose holder is away: its listing is this device's own copy, or the holder's absence, as evs answers a
// read of the directory as it stands now.
type testAwayEnclaveVault struct {
	MemberHarnessConfigVault
	err error
}

// The holder's absence, or the device's own copy, which says that it is one.
func (self testAwayEnclaveVault) List(context.Context, *EvsReadArgs) (*EvsListing, error) {
	if self.err != nil {
		return nil, self.err
	}
	return &EvsListing{Offline: &EvsOfflineRead{}}, nil
}

// While the holder of the member's vault is away, no enclave of hers can be looked up. That says nothing of them, so it is
// neither an empty list nor a refusal of one she has open.
func TestSshEnclaveRosterSaysThatItsHolderIsAway(t *testing.T) {
	registerTestConfigAclCompiler(t)
	world, _ := newTestDaemonApprovalSettingsWorld(t, `{"version":1}`)
	store, err := world.core.EnclaveSettingsStore()
	if err != nil {
		t.Fatal(err)
	}
	place, err := store.place()
	if err != nil {
		t.Fatal(err)
	}
	if rows, err := world.core.sshEnclaveRoster(t.Context(), place.memberId); err != nil || len(rows) != 0 {
		t.Fatalf("a member with no enclave has %+v, %v", rows, err)
	}
	vault := store.args.Vault
	for _, away := range []error{nil, &EvsHolderOfflineError{Holder: "desk", Err: ErrStorageHolderOffline}} {
		store.args.Vault = func(id Id) MemberHarnessConfigVault {
			return testAwayEnclaveVault{MemberHarnessConfigVault: vault(id), err: away}
		}
		rows, err := world.core.sshEnclaveRoster(t.Context(), place.memberId)
		if len(rows) != 0 || !errors.Is(err, errRemoteHarnessUnread) || harnessSessionRefused(err) {
			t.Errorf("with their holder away, told as %v: %+v, %v", away, rows, err)
		}
	}
}
