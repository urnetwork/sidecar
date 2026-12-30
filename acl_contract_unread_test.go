//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"testing"
)

// What a gate refuses for want of knowing is told from what a network's policy refuses, and what a network without a
// policy is answered then is what the gate answers it once it knows (acl_contract_unread.go).
func TestAGateThatCannotTellIsToldFromARefusal(t *testing.T) {
	net := newAclContractTestNet()
	a, b := net.fixture.device(net.owner), net.fixture.device(net.owner)
	net.heads.hold = make(chan struct{})
	gate, clock, loads := newAclContractTestGate(t, net.states, net.heads)
	client := func(networkId Id) AclContractEnd {
		return AclContractEnd{Known: true, NetworkId: networkId, SubjectClientId: NewId()}
	}
	customerId := NewId()
	customer := &AclContractRequest{Source: client(customerId), Destination: client(NewId())}
	between := &AclContractRequest{Source: client(customerId), Destination: client(customerId)}
	for name, request := range map[string]*AclContractRequest{
		"a customer":              customer,
		"a network with a policy": {Source: net.sidecarEnd(a), Destination: net.sidecarEnd(b)},
	} {
		if verdict := gate.Decide(request, aclTestNow); verdict.Allowed() || !verdict.Unread() {
			t.Errorf("%s before any heads: %+v", name, verdict)
		}
	}
	close(net.heads.hold)
	if err := aclContractTestNextLoad(t, loads); err != nil {
		t.Fatal(err)
	}
	<-clock.armed

	for _, request := range []*AclContractRequest{customer, between} {
		known, unread := gate.Decide(request, aclTestNow), AclContractWithoutPolicy(request)
		if !known.Allowed() || known.Unread() || unread.Outcome != known.Outcome || unread.Class != known.Class {
			t.Errorf("a customer is answered %+v by the gate, and %+v while it can't tell", known, unread)
		}
	}
	if known, unread := gate.PeerView(customerId), AclPeerViewWithoutPolicy(); unread.Listing != known.Listing {
		t.Errorf("a customer's peer list is %v by the gate, and %v while it can't tell", known.Listing, unread.Listing)
	}
	// an end the query found no facts of: no policy of a network refused it
	if verdict := gate.Decide(&AclContractRequest{Source: AclContractEnd{}, Destination: client(customerId)}, aclTestNow); verdict.Allowed() || !verdict.Unread() {
		t.Errorf("an end without facts: %+v", verdict)
	}
	// a network's own refusals are none of these: its state not loaded, and then no rule that reaches
	if verdict := aclContractDecide(gate, net.sidecarEnd(a), net.sidecarEnd(b), false); verdict.Allowed() || verdict.Unread() {
		t.Errorf("a network whose state has not loaded: %+v", verdict)
	}
	// (two of its sidecars would witness each other by a control contract, so one end is an app's)
	net.states.install(net.networkId, net.fixture.state(t))
	if verdict := aclContractDecide(gate, net.sidecarEnd(a), net.clientEnd(NewId(), net.owner, true), false); verdict.Allowed() || verdict.Unread() ||
		verdict.Reason != AclContractReasonNoReach {
		t.Errorf("a pair that no rule reaches: %+v", verdict)
	}
	// two sidecars that no rule lets reach each other still witness each other, over a control contract alone
	if verdict := aclContractDecide(gate, net.sidecarEnd(a), net.sidecarEnd(b), false); !verdict.Allowed() || verdict.Unread() ||
		verdict.Class != AclContractClassControl || verdict.Reason != AclContractReasonWitness {
		t.Errorf("two sidecars that no rule lets reach each other: %+v", verdict)
	}
}
