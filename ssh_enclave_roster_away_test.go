//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"errors"
	"testing"
)

// A member's vault whose holder is away: its listing is this device's own copy.
type testAwayEnclaveVault struct{ MemberHarnessConfigVault }

func (self testAwayEnclaveVault) List(context.Context, *EvsReadArgs) (*EvsListing, error) {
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
	store.args.Vault = func(id Id) MemberHarnessConfigVault { return testAwayEnclaveVault{MemberHarnessConfigVault: vault(id)} }
	rows, err := world.core.sshEnclaveRoster(t.Context(), place.memberId)
	if len(rows) != 0 || !errors.Is(err, ErrRemoteHarnessUnavailable) || harnessSessionRefused(err) {
		t.Fatalf("with their holder away: %+v, %v", rows, err)
	}
}
