// The state holds each subject's identity key and forwarding key by hash alone (BridgeIdentity.identity_key_sha256,
// forward_key_sha256; D-TEAM-44), so VerifyPrincipal takes the key from the delegation's Signed.public_key and only
// where its bridge.SigningKeyHash is the hash the state lists for the signer_id's subject (§17.9's verify: never by
// trying keys). Each case alone refuses the contract beside the twin that passes.

package device_test

import (
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// signedBytes with its Signed.public_key replaced by carried, nil for none: the signature and the body stay.
func principalTestCarrying(t *testing.T, signedBytes []byte, carried []byte) []byte {
	t.Helper()
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(signedBytes, signed); err != nil {
		t.Fatal(err)
	}
	signed.PublicKey = carried
	changed, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	return changed
}

func TestVerifyPrincipalTakesTheKeyOnlyFromTheDelegationUnderTheStatesHash(t *testing.T) {
	subjectKey := sidecartest.SigningKeyOf(sidecartest.BridgeFixtureIdentityKey(egressTestUntagged))
	forwardKey := forwardTestKey(egressTestUntagged)
	forwardDelegationId := forwardTestDelegationId(egressTestUntagged)
	// a forger of each path's kind of key: the seam's for an identity key, a double key for a forwarding key
	forger := principalTestOtherKey
	forwardForger := forwardTestKey(0x77)
	paths := []struct {
		name string
		// the delegation as the subject's key of this path signs and carries it
		signed func() []byte
		// the delegation as the forger signs it under the subject's ids, carrying the forger's own key, every id and
		// key_id consistent with that key: the signature verifies under what it carries
		forged func() []byte
		// the subject's public key on this path, and the forger's
		publicKey       []byte
		forgerPublicKey []byte
	}{
		{
			name:   "the identity key",
			signed: func() []byte { return principalTestSigned(t, principalTestDelegation()) },
			forged: func() []byte {
				return principalTestSign(t, principalTestDelegation(), forger, bridge.SignedType_SIGNED_WINDOW_DELEGATION)
			},
			publicKey:       subjectKey.PublicKey(),
			forgerPublicKey: forger.PublicKey(),
		},
		{
			name:   "the forwarding key",
			signed: func() []byte { return forwardTestSigned(t, principalTestDelegation()) },
			forged: func() []byte {
				return forwardTestSign(t, principalTestDelegation(), forwardForger, forwardDelegationId, forwardForger.PublicKey(),
					bridge.SignedType_SIGNED_WINDOW_DELEGATION)
			},
			publicKey:       forwardKey.PublicKey(),
			forgerPublicKey: forwardForger.PublicKey(),
		},
	}
	for _, path := range paths {
		cases := []struct {
			name       string
			delegation func() []byte
			admits     bool
		}{
			{name: "its key carried", delegation: path.signed, admits: true},
			{name: "no key carried", delegation: func() []byte { return principalTestCarrying(t, path.signed(), nil) }},
			{name: "its key cut short", delegation: func() []byte {
				return principalTestCarrying(t, path.signed(), path.publicKey[:len(path.publicKey)-1])
			}},
			{name: "another key carried beside its signature", delegation: func() []byte {
				return principalTestCarrying(t, path.signed(), path.forgerPublicKey)
			}},
			{name: "another key's signature carrying that key", delegation: path.forged},
			{name: "another key's signature carrying its key", delegation: func() []byte {
				return principalTestCarrying(t, path.forged(), path.publicKey)
			}},
		}
		for i, c := range cases {
			test := newForwardEgressTest(t)
			contract := principalTestContractOf(byte(i+1), c.delegation())
			principal := forwardTestPrincipal(test.policy, contract)
			if admitted := principal != nil; admitted != c.admits {
				t.Errorf("%s, %s: admitted %t, want %t", path.name, c.name, admitted, c.admits)
			}
			nat := newPrincipalTestNat(test.policy)
			for _, flow := range principalTestFlows {
				nat.open(contract, flow.ipProtocol, flow.to)
			}
			if opened := nat.socketCount != 0; opened != c.admits {
				t.Errorf("%s, %s: %d sockets", path.name, c.name, nat.socketCount)
			}
		}
	}
	// a state that lists no hash, or one of another length, for the subject admits nothing under any carried key
	for name, keyHash := range map[string][]byte{"no hash": nil, "a hash cut short": sidecartest.SigningKeyHashOf(subjectKey.PublicKey())[:16],
		"the key itself": subjectKey.PublicKey()} {
		test := newEgressTest(t, device.BridgePolicyProfileHost, device.PostureEnforcingDocument, egressTestFixture())
		test.input.BridgeState.Identities[0].IdentityKeySha256 = keyHash
		test.republish()
		contract := principalTestContractOf(1, principalTestSigned(t, principalTestDelegation()))
		if principal := test.policy.VerifyPrincipalForTest(contract.sourceId, contract.sessionKey, contract.sealedNetwork,
			contract.sealedSubject, contract.delegation); principal != nil {
			t.Errorf("a state listing %s for the subject admitted %+v", name, principal)
		}
	}
}
