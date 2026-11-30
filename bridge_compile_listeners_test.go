// LSTN-M13-07's compile (bridge_compile_listeners.go): a document's listener grant fills each subject's listener rows, its ports
// the device's, with the subject's own overlay addresses beside them, and a document without one fills none; and the
// implicit document's rule gives rows only while the network's acknowledgment of listeners:publish stands, expiring at a
// grace's end. On every leg, as the compile is.

package sidecar

import (
	"bytes"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The compile net's view under rows holding one listener rule of ruleId, member sources to listener:* with dial,
// ports in the local policy where ports is not nil, and a document where hasDocument says.
func testListenersCompileView(t *testing.T, net *testBridgeCompileNet, ruleId Id, hasDocument bool, ports []AclPortRange) *testBridgeCompileView {
	t.Helper()
	view := net.view()
	rows := &protocol.AclRows{HasDocument: hasDocument}
	local := &AclLocalPolicy{HasDocument: hasDocument}
	if ruleId != (Id{}) {
		rows.Rules = append(rows.Rules, &protocol.AclRule{
			RuleId:       ruleId.Bytes(),
			SrcAtoms:     [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER).Bytes()},
			Targets:      []*protocol.AclTarget{{Listener: AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_NETWORK).Bytes()}},
			Actions:      []uint32{uint32(protocol.AclAction_ACL_ACTION_DIAL)},
			PortsLimited: ports != nil,
		})
		local.Rules = append(local.Rules, AclLocalRule{RuleId: ruleId, Ports: ports})
	}
	acl, err := NewAclState(rows, view.state)
	if err != nil {
		t.Fatal(err)
	}
	view.acl, view.aclLocal = acl, local
	return view
}

// A document's listener grant gives each sidecar that reaches S by it, the peer and the other member's laptop, a row a
// port range, tcp:3000 here, beside its own overlay address, which a delivered flow's source keeps only to be; one with
// no ports gives a row of every protocol; and a document without the rule gives no listener row and no address.
func TestListenersCompileFillsListenerRows(t *testing.T) {
	net := newTestBridgeCompileNet(t)
	ruleId := testConfigId("listeners document rule")
	_, rules := testBridgeCompile(t, testListenersCompileView(t, net, ruleId, true, []AclPortRange{{Protocol: aclIpProtocolTcp, First: 3000, Last: 3000}}), net.local())
	for _, device := range []testConfigDevice{net.peer, net.other} {
		subject := testBridgeCompileSubject(rules, device.sidecarId)
		if subject == nil {
			t.Fatalf("no subject of %s", device.sidecarId)
		}
		want := []*bridge.BridgeRuleReach{{Protocol: aclIpProtocolTcp, Ports: []*bridge.BridgePortRange{{First: 3000, Last: 3000}}}}
		if !slices.EqualFunc(subject.GetListener(), want, func(a *bridge.BridgeRuleReach, b *bridge.BridgeRuleReach) bool { return proto.Equal(a, b) }) {
			t.Errorf("%s's listener rows: %v", device.sidecarId, subject.GetListener())
		}
		if len(subject.GetAddresses()) != 1 || len(subject.GetDial()) != 0 {
			t.Errorf("%s's addresses %v and dial rows %v", device.sidecarId, subject.GetAddresses(), subject.GetDial())
		}
	}
	if subject := testBridgeCompileSubject(rules, net.peer.sidecarId); subject.GetAddresses()[0] != testBridgeIpv4(100, 80, 3, 9) {
		t.Errorf("the peer's address: %v", subject.GetAddresses())
	}

	_, every := testBridgeCompile(t, testListenersCompileView(t, net, ruleId, true, nil), net.local())
	if subject := testBridgeCompileSubject(every, net.peer.sidecarId); len(subject.GetListener()) != 1 || subject.GetListener()[0].GetProtocol() != 0 ||
		len(subject.GetListener()[0].GetPorts()) != 0 {
		t.Errorf("a rule with no ports: %v", subject.GetListener())
	}

	_, none := testBridgeCompile(t, testListenersCompileView(t, net, Id{}, true, nil), net.local())
	for _, subject := range none.GetSubjects() {
		if len(subject.GetListener()) != 0 || len(subject.GetAddresses()) != 0 {
			t.Errorf("a document with no listeners rule gave %s rows %v", Id(subject.GetSidecarId()), subject.GetListener())
		}
	}
}

// The implicit document's listeners rule (Q-LSTN-8): in a network with no document it gives no row while the network's
// acknowledgment of listeners:publish does not stand; rows with no expiry where it stands at the current version; rows
// expiring at the grace's end where it stands only within a new version's; and a document's rule of another id is never
// held to it.
func TestListenersCompileHoldsTheImplicitRuleToTheNetworksAcknowledgment(t *testing.T) {
	net := newTestBridgeCompileNet(t)
	implicitId := ListenersImplicitRuleId()
	compileWith := func(ack *BridgeListenersNetworkAck) *bridge.BridgeRuleSubject {
		local := net.local()
		local.ListenersNetworkAck = ack
		_, rules := testBridgeCompile(t, testListenersCompileView(t, net, implicitId, false, nil), local)
		return testBridgeCompileSubject(rules, net.peer.sidecarId)
	}
	if subject := compileWith(nil); len(subject.GetListener()) != 0 || len(subject.GetAddresses()) != 0 {
		t.Fatalf("no acknowledgment: %v", subject.GetListener())
	}
	if subject := compileWith(&BridgeListenersNetworkAck{}); len(subject.GetListener()) != 1 || subject.GetListener()[0].GetExpires() != 0 {
		t.Fatalf("the current version's acknowledgment: %v", subject.GetListener())
	}
	graceEnd := time.UnixMilli(net.timeMs).Add(time.Hour)
	if subject := compileWith(&BridgeListenersNetworkAck{Until: graceEnd}); len(subject.GetListener()) != 1 ||
		subject.GetListener()[0].GetExpires() != graceEnd.UnixMilli() {
		t.Fatalf("within the grace: %v", subject.GetListener())
	}
	// a grace already past at the state's time gives no row
	if subject := compileWith(&BridgeListenersNetworkAck{Until: time.UnixMilli(net.timeMs)}); len(subject.GetListener()) != 0 {
		t.Fatalf("past the grace: %v", subject.GetListener())
	}
	// a document's listeners rule, under the same id or another, is the document's: no acknowledgment holds it
	_, rules := testBridgeCompile(t, testListenersCompileView(t, net, implicitId, true, nil), net.local())
	if subject := testBridgeCompileSubject(rules, net.peer.sidecarId); len(subject.GetListener()) != 1 {
		t.Fatalf("a document's rule: %v", subject.GetListener())
	}
	if !bytes.Equal(implicitId.Bytes(), aclImplicitFeatureRuleId(AuthFeatureListeners, 0).Bytes()) {
		t.Fatal("the implicit rule's id is not the fragment's first")
	}
}
