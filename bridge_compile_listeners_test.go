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

// A device the listeners rule alone lets reach another's listed entries holds a link to it at its address, and its
// private name beside it, as to one it may dial (§26.7: any client sends to ip:port); a document with no such rule links
// and names nobody.
func TestListenersCompileLinksTheHostsItReaches(t *testing.T) {
	net := newTestBridgeCompileNet(t)
	net.namesFile = testConfigMarshal(t, &protocol.ConfigNameTable{Names: []*protocol.ConfigName{
		{SidecarId: net.peer.sidecarId.Bytes(), Name: "desktop"},
	}})
	ports := []AclPortRange{{Protocol: aclIpProtocolTcp, First: 3000, Last: 3000}}
	compiled, rules := testBridgeCompile(t, testListenersCompileView(t, net, testConfigId("listeners document rule"), true, ports), net.local())
	entry := testBridgeCompileEntry(rules, testBridgePrefix(100, 80, 3, 9, 32))
	if entry == nil || entry.GetKind() != bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_LINK || len(entry.GetLinks()) != 1 ||
		!bytes.Equal(entry.GetLinks()[0].GetTargetSidecarId(), net.peer.sidecarId.Bytes()) {
		t.Errorf("the desktop's entry under the listeners rule: %v", entry)
	}
	if address := compiled.State.GetNames()["desktop"]; address != testBridgeIpv4(100, 80, 3, 9) {
		t.Errorf("the desktop's name under the listeners rule: %v", compiled.State.GetNames())
	}

	compiled, rules = testBridgeCompile(t, testListenersCompileView(t, net, Id{}, true, nil), net.local())
	if entry := testBridgeCompileEntry(rules, testBridgePrefix(100, 80, 3, 9, 32)); entry != nil {
		t.Errorf("a document with no listeners rule linked the desktop: %v", entry)
	}
	if _, named := compiled.State.GetNames()["desktop"]; named {
		t.Error("a document with no listeners rule named the desktop")
	}
}

// A tagged device of a network with no document, which may dial nobody, holds its links by the implicit document's
// listeners rule while the network's acknowledgment of listeners:publish stands, as the host's rows admit it.
func TestListenersCompileLinksATaggedDeviceUnderTheNetworksAcknowledgment(t *testing.T) {
	serverTag := testConfigId("tag server")
	net := newTestBridgeRouteSelfNet(t, serverTag)
	delegation := net.delegate(net.owner, "listeners server", []Id{serverTag}, 1, net.timeMs+testBridgeDayMs)
	server := net.device("listeners server", Id{})
	if verdict := net.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.agentAdmission(delegation, server, false, delegation.notAfter)); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	view := net.view()
	implicitId := ListenersImplicitRuleId()
	acl, err := NewAclState(&protocol.AclRows{Rules: []*protocol.AclRule{{
		RuleId:   implicitId.Bytes(),
		SrcAtoms: [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_TAGGED).Bytes()},
		Targets:  []*protocol.AclTarget{{Listener: AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_NETWORK).Bytes()}},
		Actions:  []uint32{uint32(protocol.AclAction_ACL_ACTION_DIAL)},
	}}}, view.state)
	if err != nil {
		t.Fatal(err)
	}
	view.acl, view.aclLocal = acl, &AclLocalPolicy{Rules: []AclLocalRule{{RuleId: implicitId}}}
	linked := func(ack *BridgeListenersNetworkAck) bool {
		local := net.localOf(server)
		local.ListenersNetworkAck = ack
		_, rules := testBridgeCompile(t, view, local)
		return testBridgeCompileEntry(rules, testBridgePrefix(100, 80, 3, 9, 32)) != nil
	}
	if linked(nil) {
		t.Error("the server is linked to the desktop with no acknowledgment")
	}
	if !linked(&BridgeListenersNetworkAck{}) {
		t.Error("the server is not linked to the desktop while the acknowledgment stands")
	}
	if linked(&BridgeListenersNetworkAck{Until: time.UnixMilli(net.timeMs)}) {
		t.Error("the server is linked to the desktop past the acknowledgment's grace")
	}
}
