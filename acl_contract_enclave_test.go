//go:build !sidecar_http && !ios_extension

// The contract gate with a cloud computer at one end (acl_contract_enclave.go).

package sidecar

import (
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The gate over the net's rows with the enclaves feature on.
func (self *aclContractTestNet) enclaveGate(t *testing.T) *AclContractGate {
	t.Helper()
	self.states.install(self.networkId, testPredicateState(t, self.fixture, AuthFeatureEnclaves))
	gate, _, _ := newAclContractTestGate(t, self.states, self.heads)
	return gate
}

// A person's device reaches their own agents' enclave, and it answers. What it starts itself is a control contract.
// Another member's device reaches it no further than that, and an enclave that was stopped has nothing.
func TestAclContractGateAgentsEnclave(t *testing.T) {
	net := newAclContractTestNet()
	fixture := net.fixture
	member, laptop := fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_MEMBER)
	another, stranger := fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_MEMBER)
	// a device's row names its member, as every admission writes it
	fixture.admission(laptop).Row.MemberId, fixture.admission(stranger).Row.MemberId = member.Bytes(), another.Bytes()
	enclave := testPredicateEnclave(fixture, member, laptop)
	fixture.admission(enclave).Row.Sponsor = member.Bytes()
	fixture.view.sponsors[enclave] = member
	provider := AclContractEnd{Known: true, NetworkId: NewId(), SubjectClientId: NewId()}

	gate := net.enclaveGate(t)
	laptopEnd, enclaveEnd, strangerEnd := net.sidecarEnd(laptop), net.sidecarEnd(enclave), net.sidecarEnd(stranger)
	if verdict := aclContractDecide(gate, laptopEnd, enclaveEnd, false); verdict.Outcome != AclContractAllow || verdict.Class != AclContractClassData {
		t.Errorf("the person's laptop to their enclave: %+v", verdict)
	}
	if verdict := aclContractDecide(gate, enclaveEnd, laptopEnd, true); verdict.Outcome != AclContractAllow || verdict.Class != AclContractClassData {
		t.Errorf("the enclave's answer: %+v", verdict)
	}
	if verdict := aclContractDecide(gate, enclaveEnd, laptopEnd, false); verdict.Outcome != AclContractReply || verdict.Class != AclContractClassData ||
		verdict.noOrigin != AclContractAllow || verdict.noOriginReason != AclContractReasonWitness {
		t.Errorf("what the enclave starts to its person's laptop: %+v", verdict)
	}
	for name, ends := range map[string][2]AclContractEnd{"to": {strangerEnd, enclaveEnd}, "from": {enclaveEnd, strangerEnd}} {
		if verdict := aclContractDecide(gate, ends[0], ends[1], false); verdict.Outcome != AclContractAllow || verdict.Class != AclContractClassControl {
			t.Errorf("%s another member's device: %+v", name, verdict)
		}
	}
	if verdict := aclContractDecide(gate, enclaveEnd, provider, false); verdict.Outcome != AclContractAllow {
		t.Errorf("the enclave to a provider: %+v", verdict)
	}

	// its egress row holds for it, the network's for every cloud computer first
	rows, err := proto.Marshal(&bridge.BridgeRows{Egress: []*bridge.BridgeEgressRow{{Subject: EnclaveTagAtom().Bytes(), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE}}})
	if err != nil {
		t.Fatal(err)
	}
	fixture.rows.Bridge = rows
	if verdict := aclContractDecide(net.enclaveGate(t), enclaveEnd, provider, false); verdict.Reason != AclContractReasonEgress {
		t.Errorf("an enclave with no internet to a provider: %+v", verdict)
	}
	fixture.rows.Bridge = nil

	fixture.rows.Suspensions = append(fixture.rows.Suspensions, &protocol.AclSuspension{Subject: enclave.Bytes(), SuspendId: NewId().Bytes()})
	stopped := net.enclaveGate(t)
	for name, ends := range map[string][2]AclContractEnd{"to": {laptopEnd, enclaveEnd}, "from": {enclaveEnd, laptopEnd}, "out of": {enclaveEnd, provider}} {
		if verdict := aclContractDecide(stopped, ends[0], ends[1], false); verdict.Outcome != AclContractRefuse {
			t.Errorf("%s a suspended enclave: %+v", name, verdict)
		}
	}
}
