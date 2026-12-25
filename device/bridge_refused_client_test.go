// The clients a host tells of (bridge_refused_client.go): a contract refused because the state binds its sealed client
// to no device names that client and its delegation's device to the callbacks, at each refusal; one whose client the
// state gives another device, whose delegation does not verify, or that passes names none. The refusals of a client a later
// state binds to that device leave the principal_mismatch alarm, and no others do.

package device_test

import (
	"slices"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/device"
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

// The status after a laptop that paired again was refused and then bound: the first refusals, made before the state knew
// its new client, raise no standing principal_mismatch, while the alarm stands for a client no state binds, for one a
// state gives another device than its delegation's, and for refusals past the count the hook keeps apart.
func TestARefusedClientLaterBoundLeavesThePrincipalMismatchAlarm(t *testing.T) {
	const pairedSeed, strangerSeed, siblingSeed, pastSeed = 0x7F, 0x7E, 0x7D, 0x7C
	alarmed := func(test *stateTest) bool {
		return slices.ContainsFunc(test.bridge.Status().Alarms, func(alarm device.BridgeAlarm) bool {
			return alarm.Kind == device.BridgeAlarmPrincipalMismatch
		})
	}
	// opens a contract sealed to the client of seed under the untagged subject's delegation
	admits := func(test *stateTest, seed byte) bool {
		networkId := connect.Id(test.log.NetworkId())
		delegation := principalTestDelegation()
		delegation.NetworkId = networkId[:]
		delegation.TargetSidecarId = test.bridge.Decision().SidecarId
		delegation.NotAfterMs = egressTestTimeMs + 24*egressTestHourMs
		contract := principalTestContractOf(seed, forwardTestSigned(t, delegation))
		return test.bridge.VerifyPrincipalForTest(contract.sourceId, contract.sessionKey, networkId,
			sidecartest.BridgeFixtureClientId(seed), contract.delegation) != nil
	}
	// the next state, each subject's further clients beside its first
	bind := func(test *stateTest, clients map[byte][]byte) {
		fixture := dispositionTestFixture()
		for i, subject := range fixture.Subjects {
			fixture.Subjects[i].Clients = append([]byte{subject.Sidecar}, clients[subject.Sidecar]...)
		}
		state, stateLog := test.log.State(fixture.Bytes(), true)
		state.Identities = stateTestIdentities(fixture)
		forwardTestIdentities(state.Identities, fixture)
		state.DaemonListeners = egressTestListeners
		if err := test.bridge.SetState(state, stateLog); err != nil {
			t.Fatal(err)
		}
	}

	test := newForwardStateTest(t)
	if alarmed(test) {
		t.Fatal("an alarm before any refusal")
	}
	if admits(test, pairedSeed) || admits(test, pairedSeed) || !alarmed(test) {
		t.Fatal("a client no state binds was admitted, or raised no alarm")
	}
	bind(test, map[byte][]byte{egressTestUntagged: {pairedSeed}})
	if !admits(test, pairedSeed) || alarmed(test) {
		t.Error("the client its device paired again as is refused, or its first refusals still alarm")
	}
	if admits(test, siblingSeed) || !alarmed(test) {
		t.Error("another client no state binds was admitted, or raised no alarm")
	}
	bind(test, map[byte][]byte{egressTestUntagged: {pairedSeed}, egressTestTagged: {siblingSeed}})
	if admits(test, siblingSeed) || !alarmed(test) {
		t.Error("a client of another device than its delegation's was admitted, or its alarm left")
	}

	// two refused clients, and room for one
	bounded := newStateTestWithSettings(t, dispositionTestFixture(), true, func(settings *device.BridgeSettings) {
		settings.RefusedClientMaxCount = 1
	})
	bind(bounded, nil)
	if admits(bounded, strangerSeed) || admits(bounded, pastSeed) || !alarmed(bounded) {
		t.Fatal("clients no state binds were admitted, or raised no alarm")
	}
	bind(bounded, map[byte][]byte{egressTestUntagged: {strangerSeed, pastSeed}})
	if !admits(bounded, pastSeed) || !alarmed(bounded) {
		t.Error("a client past the count is refused once bound, or its refusal was taken for a known one's")
	}
}
