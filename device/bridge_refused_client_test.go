// The clients a host tells of (bridge_refused_client.go): a contract refused because the state binds its sealed client
// to no device names that client and its delegation's device to the callbacks, at each refusal; one whose client the
// state gives another device, whose delegation does not verify, or that passes names none.

package device_test

import (
	"slices"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/sidecartest"
)

// The laptop's VPN component after the laptop paired again: its contracts are sealed to the laptop's new client, which
// no state of the host binds, under a delegation the laptop's forwarding key signed.
func TestARefusedContractTellsTheClientNoDeviceHas(t *testing.T) {
	test := newForwardStateTest(t)
	type told struct {
		clientId  connect.Id
		sidecarId connect.Id
	}
	heard := []told{}
	remove := test.bridge.AddRefusedClientCallback(func(clientId connect.Id, subjectSidecarId connect.Id) {
		heard = append(heard, told{clientId: clientId, sidecarId: subjectSidecarId})
	})

	networkId := connect.Id(test.log.NetworkId())
	delegation := principalTestDelegation()
	delegation.NetworkId = networkId[:]
	delegation.TargetSidecarId = test.bridge.Decision().SidecarId
	delegation.NotAfterMs = egressTestTimeMs + 24*egressTestHourMs
	signed := forwardTestSigned(t, delegation)
	admits := func(contractSeed byte, sealedSubject connect.Id, delegationBytes []byte) bool {
		contract := principalTestContractOf(contractSeed, delegationBytes)
		return test.bridge.VerifyPrincipalForTest(contract.sourceId, contract.sessionKey, networkId, sealedSubject, contract.delegation) != nil
	}

	if !admits(1, sidecartest.BridgeFixtureClientId(egressTestUntagged), signed) {
		t.Fatal("the laptop's own client was refused")
	}
	if admits(2, sidecartest.BridgeFixtureClientId(egressTestTagged), signed) {
		t.Fatal("another device's client was admitted")
	}
	newClientId := sidecartest.BridgeFixtureClientId(0x7F)
	flipped := slices.Clone(signed)
	flipped[len(flipped)-1] ^= 1
	if admits(3, newClientId, flipped) || admits(4, connect.Id{}, signed) {
		t.Fatal("a delegation that does not verify, or a contract sealed to no client, was admitted")
	}
	if len(heard) != 0 {
		t.Fatalf("told of %v before a client no device has", heard)
	}

	want := told{clientId: newClientId, sidecarId: connect.Id(sidecartest.BridgeFixtureSidecarId(egressTestUntagged))}
	if admits(5, newClientId, signed) || admits(6, newClientId, signed) {
		t.Fatal("a client no device has was admitted")
	}
	if !slices.Equal(heard, []told{want, want}) {
		t.Fatalf("told of %v, want %v at each of two refusals", heard, want)
	}
	remove()
	if admits(7, newClientId, signed); len(heard) != 2 {
		t.Fatalf("a removed callback was told: %v", heard)
	}
}
