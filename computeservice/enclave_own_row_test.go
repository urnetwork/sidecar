// The broker's caller for an agents' enclave's incarnation, from a signed admission (DESIGN-COMPUTE §11.11, QD-1808).

package computeservice

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The network an incarnation is admitted to, on the real compiler, and the broker's state over it.
func newTestEnclaveOwnRow(t *testing.T) (*sidecartest.AdmissionNet, *sidecartest.AdmissionDevice, func() (*ComputeCaller, ComputeAuthAnswer)) {
	net := sidecartest.NewNet(t.Context(), nil)
	t.Cleanup(net.Close)
	tier, err := net.AdmissionTier()
	if err != nil {
		t.Fatal(err)
	}
	tier.AclCompile = sidecartest.AclAdmissionCompile
	network := sidecartest.NewAdmissionNet(t, tier)
	t.Cleanup(network.Close)
	_, incarnation := network.AdmitVaultRunner()
	gate := newTestComputeGate()
	state := NewComputeAuthState(gate, &testComputeRevocations{}, network.Clock())
	return network, incarnation, func() (*ComputeCaller, ComputeAuthAnswer) {
		config := network.State()
		acl, err := config.Acl()
		if err != nil {
			t.Fatal(err)
		}
		gate.snapshots[network.NetworkId()] = &sidecar.AclGateSnapshot{Pin: config.Pin(), Config: config, Acl: acl}
		return state.Caller(testComputePrincipal(network.NetworkId(), incarnation.SidecarId))
	}
}

// The row of an agents' enclave names its sponsor and its tags at once, which AclState.Admitted answers for no sidecar.
// The incarnation is still a caller, with no member, that may read its own enclave and act as no device, until its signed
// interval ends: refused, it would never read its own state, and a stopped one would never sign its own revocation.
func TestComputeAuthStateTakesAnIncarnationForItsOwnRow(t *testing.T) {
	network, _, read := newTestEnclaveOwnRow(t)
	caller, answer := read()
	if answer != ComputeAuthAllowed || !caller.EnclaveIncarnation || !caller.Tagged() || caller.MemberId != (sidecar.Id{}) ||
		caller.Role != bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED {
		t.Fatalf("the incarnation's caller is %+v (%v)", caller, answer)
	}
	sponsorId, ok := network.State().Sponsor(caller.SidecarId)
	if !ok || caller.SponsorId != sponsorId || caller.EnclaveTagId != sidecar.EnclaveIdTagAtom(network.Id("test schedule enclave")) {
		t.Errorf("the incarnation's sponsor is %s, want %s, and its tag %s", caller.SponsorId, sponsorId, caller.EnclaveTagId)
	}
	if !enclaveOwnState(caller, network.Id("test schedule enclave")) {
		t.Error("the incarnation may not read its own enclave")
	}
	if enclaveOwnState(caller, network.Id("another enclave")) || enclaveDevice(caller) {
		t.Error("the incarnation reads another enclave or acts as a device")
	}
	network.Clock().Advance(time.Hour)
	if caller, answer := read(); answer != ComputeAuthDenied {
		t.Errorf("past its signed interval the incarnation's caller is %+v (%v)", caller, answer)
	}
}

// An incarnation that revoked itself is no caller.
func TestComputeAuthStateRefusesARevokedIncarnation(t *testing.T) {
	network, incarnation, read := newTestEnclaveOwnRow(t)
	network.MustLand(network.Sign(incarnation, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		network.Revocation(incarnation, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED, 0)))
	if caller, answer := read(); answer != ComputeAuthDenied {
		t.Fatalf("a revoked incarnation's caller is %+v (%v)", caller, answer)
	}
}
