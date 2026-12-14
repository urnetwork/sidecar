//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The compile net (bridge_compile_test.go) for the external badge tests (listeners_badge_test.go), which evaluate a
// badge with device's own code and so cannot reach the net themselves.

package sidecar

import (
	"net/netip"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A network policy the badge tests name.
type ListenersBadgeDocumentForTest string

const (
	// no document: DESIGN's allow-all for untagged sources
	ListenersBadgeNoDocumentForTest ListenersBadgeDocumentForTest = "none"
	// no document, the listeners feature on: its implicit rule, autogroup:tagged to listener:*, with no network
	// acknowledgment of listeners:publish standing
	ListenersBadgeImplicitForTest ListenersBadgeDocumentForTest = "implicit"
	// the same, an Owner's acknowledgment standing for the network
	ListenersBadgeImplicitAcknowledgedForTest ListenersBadgeDocumentForTest = "implicit, acknowledged"
	// the same, the acknowledgment standing only by a new version's grace, which has ended
	ListenersBadgeImplicitGraceEndedForTest ListenersBadgeDocumentForTest = "implicit, grace ended"
	// Team's starting document's listeners rule: every client to listener:* with dial, every port
	ListenersBadgeStartingDocumentForTest ListenersBadgeDocumentForTest = "starting"
	// a saved document without the rule
	ListenersBadgeWithoutRuleForTest ListenersBadgeDocumentForTest = "without"
	// the rule narrowed to tcp:443 and tcp:8000-8999
	ListenersBadgeNarrowedForTest ListenersBadgeDocumentForTest = "narrowed"
	// the rule narrowed to autogroup:member sources on listener:tag: hosts, which the host is not
	ListenersBadgeNarrowedHostsForTest ListenersBadgeDocumentForTest = "narrowed hosts"
)

// The compile net as the badge tests read it: its host, the host's member's other device, another member's and a
// tagged server.
type ListenersBadgeNetForTest struct {
	t   *testing.T
	net *testBridgeCompileNet
	// the host, a member's laptop; the member's desktop; another member's device; a server the member sponsors, under
	// serverTag
	Host      Id
	Peer      Id
	Other     Id
	Server    Id
	serverTag Id
}

// A compile net for the badge tests, with a tagged server: a base at the tip that keeps the newest base's fold and
// head and makes the host's member the owner of the server's tag, then the server's admission by the member's laptop.
func NewListenersBadgeNetForTest(t *testing.T) *ListenersBadgeNetForTest {
	net := newTestBridgeCompileNet(t)
	serverTag := testConfigId("listeners badge server tag")
	previous := net.log.State().Base()
	configVersion := previous.GetConfigVersion() + 1
	net.heads[configVersion] = net.heads[previous.GetConfigVersion()]
	rows := net.log.baseRowsOf(t, previous)
	aclRows := &protocol.AclRows{}
	if err := proto.Unmarshal(rows.GetAcl(), aclRows); err != nil {
		t.Fatal(err)
	}
	aclRows.Atoms = append(aclRows.Atoms, &protocol.AclAtom{Atom: serverTag.Bytes(), TagOwnerMemberIds: [][]byte{net.member.Bytes()}})
	rows.Acl = testConfigMarshal(t, aclRows)
	foldedThrough := previous.GetFoldedThrough()
	verdict, err := net.pushThrough(net.makeBase(net.owner, rows, foldedThrough, configVersion, net.statesAt[foldedThrough].threshold))
	if err != nil || !verdict.Accepted() {
		t.Fatalf("the server tag's owner: %v, %v", err, verdict.Refusal)
	}
	server := net.device("listeners badge server", Id{})
	net.mustPost(net.host, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(server, []Id{serverTag}, false, net.timeMs+24*60*60*1000, 0))
	return &ListenersBadgeNetForTest{t: t, net: net, Host: net.host.sidecarId, Peer: net.peer.sidecarId, Other: net.other.sidecarId,
		Server: server.sidecarId, serverTag: serverTag}
}

// The time the net's state stands at, which a badge is evaluated at.
func (self *ListenersBadgeNetForTest) Now() time.Time {
	return time.UnixMilli(self.net.log.State().TimeMs())
}

// The host's state as viewer compiles it under document, viewer's subject's rows alone, the host's overlay address, and
// the policy a badge reads beside the rows; as listenersSidecarViewNetwork compiles one.
func (self *ListenersBadgeNetForTest) HostState(document ListenersBadgeDocumentForTest, viewer Id) (*bridge.BridgeState, netip.Addr, ListenersBadgePolicy) {
	self.t.Helper()
	view := self.net.view()
	noDocument := document == ListenersBadgeNoDocumentForTest || document == ListenersBadgeImplicitForTest ||
		document == ListenersBadgeImplicitAcknowledgedForTest || document == ListenersBadgeImplicitGraceEndedForTest
	rows := &protocol.AclRows{HasDocument: !noDocument,
		Atoms: []*protocol.AclAtom{{Atom: self.serverTag.Bytes(), TagOwnerMemberIds: [][]byte{self.net.member.Bytes()}}}}
	local := &AclLocalPolicy{HasDocument: rows.HasDocument}
	ruleId := testConfigId("listeners badge rule")
	rule := &protocol.AclRule{
		RuleId: ruleId.Bytes(),
		SrcAtoms: [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER).Bytes(),
			AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_UNTAGGED).Bytes(), AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_TAGGED).Bytes()},
		Targets: []*protocol.AclTarget{{Listener: AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_NETWORK).Bytes()}},
		Actions: []uint32{uint32(protocol.AclAction_ACL_ACTION_DIAL)},
	}
	var networkAck *BridgeListenersNetworkAck
	switch document {
	case ListenersBadgeImplicitGraceEndedForTest:
		networkAck = &BridgeListenersNetworkAck{Until: self.Now()}
		rows.Rules = append(rows.Rules, listenersImplicitRuleForTest())
	case ListenersBadgeImplicitAcknowledgedForTest:
		networkAck = &BridgeListenersNetworkAck{}
		fallthrough
	case ListenersBadgeImplicitForTest:
		rows.Rules = append(rows.Rules, listenersImplicitRuleForTest())
	case ListenersBadgeStartingDocumentForTest:
		rows.Rules = append(rows.Rules, rule)
		local.Rules = append(local.Rules, AclLocalRule{RuleId: ruleId})
	case ListenersBadgeNarrowedForTest:
		rule.PortsLimited = true
		rows.Rules = append(rows.Rules, rule)
		local.Rules = append(local.Rules, AclLocalRule{RuleId: ruleId, Ports: []AclPortRange{
			{Protocol: aclIpProtocolTcp, First: 443, Last: 443}, {Protocol: aclIpProtocolTcp, First: 8000, Last: 8999}}})
	case ListenersBadgeNarrowedHostsForTest:
		rule.SrcAtoms = [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER).Bytes()}
		rule.Targets = []*protocol.AclTarget{{Listener: testConfigId("listeners badge tag").Bytes()}}
		rows.Atoms = append(rows.Atoms, &protocol.AclAtom{Atom: testConfigId("listeners badge tag").Bytes()})
		rows.Rules = append(rows.Rules, rule)
		local.Rules = append(local.Rules, AclLocalRule{RuleId: ruleId})
	}
	acl, err := NewAclState(rows, view.state)
	if err != nil {
		self.t.Fatal(err)
	}
	view.acl, view.aclLocal = acl, local
	state, address := listenersCompileHost(view, self.Host, viewer, networkAck)
	if state == nil {
		self.t.Fatalf("no state compiled for %s under %s", viewer, document)
	}
	return state, address, &listenersAclBadgePolicy{acl: acl, state: view.state, viewer: viewer, networkAck: networkAck}
}

// The subjects a host state holds rows for: what the badge's compile holds to the viewer alone.
func ListenersStateSubjectsForTest(t *testing.T, state *bridge.BridgeState) []Id {
	t.Helper()
	rules := &bridge.BridgeRules{}
	if err := proto.Unmarshal(state.GetRules(), rules); err != nil {
		t.Fatal(err)
	}
	subjects := []Id{}
	for _, subject := range rules.GetSubjects() {
		subjects = append(subjects, Id(subject.GetSidecarId()))
	}
	return subjects
}

// The listeners feature's implicit rule as a no-document network's rows hold it: autogroup:tagged dials listener:*.
func listenersImplicitRuleForTest() *protocol.AclRule {
	return &protocol.AclRule{
		RuleId:   ListenersImplicitRuleId().Bytes(),
		SrcAtoms: [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_TAGGED).Bytes()},
		Targets:  []*protocol.AclTarget{{Listener: AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_NETWORK).Bytes()}},
		Actions:  []uint32{uint32(protocol.AclAction_ACL_ACTION_DIAL)},
	}
}
