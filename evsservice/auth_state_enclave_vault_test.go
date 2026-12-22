// The evs gate binds a signed agents' incarnation to its own vault scope (QD-1987).

package evsservice

import (
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Reuse one principal across a change of the clock and a change of the signed state.
func TestAclEvsAgentsVaultBinding(t *testing.T) {
	net := sidecartest.NewNet(t.Context(), nil)
	t.Cleanup(net.Close)
	tier, err := net.AdmissionTier()
	if err != nil {
		t.Fatal(err)
	}
	tier.AclCompile = sidecartest.AclAdmissionCompile
	network := sidecartest.NewAdmissionNet(t, tier)
	t.Cleanup(network.Close)
	// an admission within a second, as almost every one is
	network.Wait(network.Clock().Now().Truncate(time.Second).Add(1400 * time.Millisecond).Sub(network.Clock().Now()))
	vaultId, runner := network.AdmitVaultRunner()
	states := sidecartest.NewFakeAclContractStates()
	install := func() {
		t.Helper()
		state := network.State()
		acl, err := state.Acl()
		if err != nil {
			t.Fatal(err)
		}
		if err := states.Install(network.NetworkId(), acl.Rows(), state); err != nil {
			t.Fatal(err)
		}
	}
	install()
	gate := NewAclEvsAuthState(states, &testRevocations{})
	id := connect.Id(runner.SidecarId)
	at := time.UnixMilli(network.State().TimeMs())
	row := network.State().SidecarRow(runner.SidecarId)
	principal := &sidecar.Principal{
		NetworkId: connect.Id(network.NetworkId()), SidecarId: &id, Audience: "evs", IssuedAt: at,
	}
	write := sidecar.AclEvsRead | sidecar.AclEvsWrite
	if gate.MatchBinding(principal) != EvsAuthAllowed || gate.HonorScope(principal, vaultId, write, at) != EvsAuthAllowed ||
		gate.HonorScope(principal, vaultId, sidecar.AclEvsAdmin, at) != EvsAuthDenied {
		t.Fatal("wrong vault binding or scope on the signed state")
	}
	admitted := time.UnixMilli(row.GetAdmittedTimeMs())
	principal.IssuedAt = admitted.Truncate(time.Second)
	if !principal.IssuedAt.Before(admitted) || gate.MatchBinding(principal) != EvsAuthAllowed {
		t.Fatal("refused a token issued in the admission's own second, which it tells as the second's start")
	}
	principal.IssuedAt = admitted.Truncate(time.Second).Add(-time.Second)
	if gate.MatchBinding(principal) != EvsAuthDenied {
		t.Fatal("accepted a binding before the signed admission")
	}
	principal.IssuedAt = at
	if gate.HonorScope(principal, vaultId, write, time.UnixMilli(row.GetNotAfter())) != EvsAuthDenied {
		t.Fatal("kept a vault scope past expiry")
	}
	network.MustLand(network.Sign(network.Owner(), bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		network.Revocation(runner, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED, 0)))
	install()
	if gate.MatchBinding(principal) != EvsAuthDenied || gate.HonorScope(principal, vaultId, write, at) != EvsAuthDenied {
		t.Fatal("kept a revoked vault binding")
	}
}
