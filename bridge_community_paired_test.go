//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The bridge's routing of the devices an island is paired with (bridge_community_paired.go; STORAGE-814 T51; §17.4's
// claim, meet and route rows; FS-148's bridge clauses): a paired device routed at its derived address and through the
// routes its answer gives, its own client linked and its private name answering; an overlapping prefix dropped, the
// island's own winning, and an identical one the earlier pairing's; nothing of the paired device's island but the
// device; a meeting kept by the island's own sidecar, the greater sidecar_id the one that moves, which the filer
// computes and holds; a forged address refusing the answer whole; Pro and Team, a host handing none, and a block that
// is not the derived one compiling the state as before; and `ur bridge`'s listing of what the bridge routes.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The compile fixture on Community: its block the network's derived one, which a Community island takes at its Genesis.
func newTestBridgePairedNet(t *testing.T) *testBridgeCompileNet {
	t.Helper()
	net := newTestBridgeCompileNet(t)
	net.blockFile = net.sign(net.owner, bridge.SignedType_SIGNED_BRIDGE_BLOCK, &bridge.BridgeBlock{Ipv4Prefix: CommunityBridgeBlock(net.networkId)})
	return net
}

// The host's local facts on Community, handing answers.
func (self *testBridgeCompileNet) pairedLocal(answers ...*BridgePairedPeer) *BridgeCompileLocal {
	local := self.local()
	local.Community = true
	local.PairedPeers = answers
	return local
}

// A device of another island the owner paired this island with: admitted with bit 5 under the owner member, and bound.
func (self *testBridgeCompileNet) paired(label string) testConfigDevice {
	self.t.Helper()
	device := self.admitPaired(label)
	self.bind(device, 1)
	return device
}

// A full device of the owner member's, admitted by the owner's device and bound.
func (self *testBridgeCompileNet) ownDevice(label string) testConfigDevice {
	self.t.Helper()
	device := self.device(label, self.ownerMemberId)
	self.admitDevice(self.owner, device, 0)
	self.bind(device, 1)
	return device
}

// What the compile's paired check makes of answers at the net's tip, as PairedRoutes does: each one's address, routes,
// drops and meeting.
func (self *testBridgeCompileNet) pairedCheck(answers ...*BridgePairedPeer) []*BridgePairedRoute {
	self.t.Helper()
	state := self.log.State()
	acl, err := state.Acl()
	if err != nil {
		self.t.Fatal(err)
	}
	taken, _ := bridgePairedAnswers(answers)
	block := &bridge.BridgeBlock{Ipv4Prefix: CommunityBridgeBlock(self.networkId)}
	t := state.TimeMs()
	settings := DefaultBridgeCompileSettings()
	classifier := bridgeCompiler{acl: acl, aclLocal: self.view().AclLocal(), t: t, now: time.UnixMilli(t), settings: settings}
	island := newBridgePairedIsland(state, bridgePairedBlocks(block, t), self.ledgerOf(self.log), settings.PairedRouteMaxCount, classifier.ruleInForce)
	return island.check(bridgePairedCandidates(state, acl, taken, t))
}

// A /32 as the wire carries it.
func testBridgePairedHost(ipv4 uint32) *bridge.BridgeIpv4Prefix {
	return &bridge.BridgeIpv4Prefix{Address: ipv4, Length: 32}
}

// The most specific entry that holds ipv4, nil for none.
func testBridgePairedCovering(rules *bridge.BridgeRules, ipv4 uint32) *bridge.BridgeRuleEntry {
	var covering *bridge.BridgeRuleEntry
	for _, entry := range rules.GetEntries() {
		prefix, err := bridgePrefixOf(entry.GetPrefix())
		if err != nil || !prefix.containsAddress(ipv4) {
			continue
		}
		if covering == nil || covering.GetPrefix().GetLength() < prefix.length {
			covering = entry
		}
	}
	return covering
}

// Whether the compile raised an alarm for a reason about a sidecar.
func testBridgePairedAlarmed(compiled *BridgeCompiled, reason SidecarBridgeAlarm, sidecarId Id) bool {
	return slices.ContainsFunc(compiled.Alarms, func(alarm BridgeAlarm) bool { return alarm.Reason == reason && alarm.SidecarId == sidecarId })
}

// No alarm names an address or a prefix (I-13).
func testBridgePairedNoValueAlarmed(t *testing.T, compiled *BridgeCompiled) {
	t.Helper()
	value := regexp.MustCompile(`[0-9]+\.[0-9]+|[0-9]/[0-9]`)
	for _, alarm := range compiled.Alarms {
		if value.MatchString(alarm.Detail) {
			t.Errorf("an alarm names a value: %q", alarm.Detail)
		}
	}
}

// The drops of a checked answer as prefix=reason, in the answer's order.
func testBridgePairedDrops(route *BridgePairedRoute) []string {
	drops := []string{}
	for _, dropped := range route.Dropped {
		drops = append(drops, dropped.Prefix+"="+string(dropped.Reason))
	}
	return drops
}

// Route row: a paired device is linked at its derived address, and through each route its answer gives, to its own
// client under the key this island admits it by; its private name answers the derived address, it is a link target,
// it serves its routes to the policy, and the answers' order or a repeat changes no byte.
func TestBridgePairedRoutes(t *testing.T) {
	net := newTestBridgePairedNet(t)
	paired := net.paired("paired laptop")
	net.namesFile = testConfigMarshal(t, &protocol.ConfigNameTable{Names: []*protocol.ConfigName{
		{SidecarId: net.peer.sidecarId.Bytes(), Name: "desktop"},
		{SidecarId: paired.sidecarId.Bytes(), Name: "paired"},
	}})
	ipv4 := testBridgePairedIpv4(t, net.networkId, paired.sidecarId, 0)
	answer := testBridgePairedAnswer(t, net.networkId, paired.sidecarId, 0, "192.0.2.0/24", "198.51.100.0/24")
	compiled, rules := testBridgeCompile(t, net.view(), net.pairedLocal(answer))
	if len(compiled.Alarms) != 0 || len(compiled.Waits) != 0 {
		t.Fatalf("alarms %v, waits %v", compiled.Alarms, compiled.Waits)
	}
	for _, prefix := range []*bridge.BridgeIpv4Prefix{testBridgePairedHost(ipv4), testBridgePrefix(192, 0, 2, 0, 24), testBridgePrefix(198, 51, 100, 0, 24)} {
		entry := testBridgeCompileEntry(rules, prefix)
		if entry == nil || entry.GetKind() != bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_LINK || len(entry.GetLinks()) != 1 {
			t.Fatalf("the entry of %v: %v", prefix, entry)
		}
		link := entry.GetLinks()[0]
		if Id(link.GetTargetSidecarId()) != paired.sidecarId || Id(link.GetTargetClientId()) != testBridgeCompileClientId(paired, 1) ||
			!bytes.Equal(link.GetTargetIdentityKeySha256(), testSigningKeyHash(paired.publicKey())) || Id(link.GetTargetMemberId()) != net.ownerMemberId {
			t.Errorf("the link of %v: %v", prefix, link)
		}
	}
	block := CommunityBridgeBlock(net.networkId).GetAddress()
	if names := compiled.State.GetNames(); names["paired"] != ipv4 || names["desktop"] != block|0x0309 {
		t.Errorf("names %v", names)
	}
	if !slices.Contains(compiled.LinkTargets, paired.sidecarId) {
		t.Errorf("link targets %v", compiled.LinkTargets)
	}
	// the island's own keep their addresses, read into the derived block
	if targets := testBridgePairedTargets(testBridgeCompileEntry(rules, testBridgePairedHost(block|0x0309))); !slices.Equal(targets, []Id{net.peer.sidecarId}) {
		t.Errorf("the island's own desktop: %v", targets)
	}

	reordered := testBridgePairedAnswer(t, net.networkId, paired.sidecarId, 0, "192.0.2.0/24", "198.51.100.0/24")
	other := net.paired("paired tablet")
	otherAnswer := testBridgePairedAnswer(t, net.networkId, other.sidecarId, 0, "203.0.113.0/24")
	first, _ := testBridgeCompile(t, net.view(), net.pairedLocal(answer, otherAnswer))
	second, _ := testBridgeCompile(t, net.view(), net.pairedLocal(otherAnswer, reordered, answer))
	if first.Digest != second.Digest {
		t.Fatal("the answers' order or a repeat changed the state")
	}

	local := net.pairedLocal(answer)
	local.AnswerServedRoutes = true
	served, _ := testBridgeCompile(t, net.view(), local)
	if prefixes := served.ServedRoutes.Prefixes(paired.sidecarId); !slices.Equal(prefixes, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24")}) {
		t.Errorf("served routes %v", prefixes)
	}
}

// A local refusal ends both directions before the person's revocation lands, even with a cached reach answer.
func TestBridgePairedLocalRefusalRemovesReach(t *testing.T) {
	net := newTestBridgePairedNet(t)
	peer := net.paired("refused until the local revocation")
	answer := testBridgePairedAnswer(t, net.networkId, peer.sidecarId, 0, "192.0.2.0/24")
	local := net.pairedLocal(answer)
	local.RefusedPairedPeers = []Id{peer.sidecarId}
	compiled, rules := testBridgeCompile(t, net.view(), local)
	if slices.Contains(compiled.LinkTargets, peer.sidecarId) {
		t.Fatal("the locally refused device still has an outgoing link")
	}
	for _, subject := range rules.GetSubjects() {
		if Id(subject.GetSidecarId()) == peer.sidecarId {
			t.Fatal("the locally refused device still has inbound reach")
		}
	}
}

// An admin's local claim reserves its address. The peer's route and name require a checked reach answer.
func TestBridgePairedAddressRequiresReach(t *testing.T) {
	net := newTestBridgePairedNet(t)
	addresses := net.ledgerOf(net.log).Addresses()
	paired := net.paired(testBridgePairedLabel(t, "bridge assigned peer %d", func(sidecarId Id) bool {
		first := testBridgePairedIpv4(t, net.networkId, sidecarId, 0)
		second := testBridgePairedIpv4(t, net.networkId, sidecarId, 1)
		return first != second && !slices.ContainsFunc(addresses, func(address *BridgeLedgerAddress) bool {
			return address.HostBits == first&0xffff || address.HostBits == second&0xffff
		})
	}))
	net.namesFile = testConfigMarshal(t, &protocol.ConfigNameTable{Names: []*protocol.ConfigName{
		{SidecarId: paired.sidecarId.Bytes(), Name: "paired"},
	}})
	claimed := testBridgePairedIpv4(t, net.networkId, paired.sidecarId, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_BRIDGE_ADDRESS, net.bridgeAddress(paired, claimed))
	if address := net.ledgerOf(net.log).Address(paired.sidecarId); address == nil || address.HostBits != claimed&0xffff {
		t.Fatalf("the test's signed local claim was not held: %+v", address)
	}
	badAnswer := testBridgePairedAnswer(t, net.networkId, paired.sidecarId, 0)
	badAnswer.Derivation = CommunityBridgeDerivationCount
	unknown := net.local()
	unknown.StorageModeUnverified = true
	for _, test := range []struct {
		name  string
		local *BridgeCompileLocal
	}{
		{name: "no answer", local: net.pairedLocal()},
		{name: "invalid answer", local: net.pairedLocal(badAnswer)},
		{name: "unknown storage mode", local: unknown},
	} {
		func(t *testing.T) {
			compiled, rules := testBridgeCompile(t, net.view(), test.local)
			if testBridgePairedLinked(rules, paired.sidecarId) || testBridgeCompileEntry(rules, testBridgePairedHost(claimed)) != nil {
				t.Fatal("the local claim routed the peer without a checked answer")
			}
			if address, found := compiled.State.GetNames()["paired"]; found {
				t.Fatalf("the local claim published the peer's name at %v", bridgeAddressOf(address))
			}
		}(t)
	}
	checked := testBridgePairedIpv4(t, net.networkId, paired.sidecarId, 1)
	answer := testBridgePairedAnswer(t, net.networkId, paired.sidecarId, 1)
	compiled, rules := testBridgeCompile(t, net.view(), net.pairedLocal(answer))
	if targets := testBridgePairedTargets(testBridgeCompileEntry(rules, testBridgePairedHost(checked))); !slices.Equal(targets, []Id{paired.sidecarId}) {
		t.Fatalf("the checked address links %v", targets)
	}
	if testBridgeCompileEntry(rules, testBridgePairedHost(claimed)) != nil || compiled.State.GetNames()["paired"] != checked {
		t.Fatal("the local claim was routed or the checked address was absent from names")
	}
}

// A known hosted tier retains the normal verified ledger routes for a bit-5 admission.
func TestBridgePairedKnownHostedUsesTheLocalLedger(t *testing.T) {
	net := newTestBridgeCompileNet(t)
	paired := net.paired("hosted peer with bit 5")
	address := testBridgeIpv4(100, 80, 6, 7)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_BRIDGE_ADDRESS, net.bridgeAddress(paired, address))
	const subnet = "192.0.2.0/24"
	net.standingRoute(paired, "hosted subnet", testBridgePairedWire(t, subnet))
	local := net.local()
	local.AnswerServedRoutes = true
	compiled, rules := testBridgeCompile(t, net.view(), local)
	for _, prefix := range []*bridge.BridgeIpv4Prefix{testBridgePairedHost(address), testBridgePairedWire(t, subnet)} {
		if got := testBridgePairedTargets(testBridgeCompileEntry(rules, prefix)); !slices.Equal(got, []Id{paired.sidecarId}) {
			t.Fatalf("a known hosted rule for %v lost its link: %v", prefix, got)
		}
	}
	if got := compiled.ServedRoutes.Prefixes(paired.sidecarId); !slices.Equal(got, []netip.Prefix{netip.MustParsePrefix(subnet)}) {
		t.Fatalf("the hosted subnet was absent: %v", got)
	}
	local.StorageModeUnverified = true
	compiled, rules = testBridgeCompile(t, net.view(), local)
	if testBridgePairedLinked(rules, paired.sidecarId) || len(compiled.ServedRoutes.Prefixes(paired.sidecarId)) != 0 {
		t.Fatal("unknown mode used the hosted addresses and subnet")
	}
}

// A paired peer's signed local subnet and delegated client cannot supply reach. Its authenticated answer is the
// only subnet input and both links use its own verified binding.
func TestBridgePairedUsesOwnBindingAndReachRoutes(t *testing.T) {
	net := newTestBridgePairedNet(t)
	peer := net.paired("paired device with local filings")
	delegatedClient := testConfigId("paired delegation host client")
	delegatedKey := testConfigDeviceKey("paired delegation host key").Public().(ed25519.PublicKey)
	net.mustPost(peer, bridge.SignedType_SIGNED_DELEGATION, net.hostForwardingStatement(peer, "paired host", delegatedClient, delegatedKey))
	if delegation := net.log.State().ForwardingDelegation(peer.sidecarId); !bytes.Equal(delegation.GetHostClientId(), delegatedClient.Bytes()) {
		t.Fatalf("the test's delegation did not stand: %v", delegation)
	}
	const declared = "192.0.2.0/24"
	const localOnly = "198.51.100.0/24"
	net.standingRoute(peer, "paired local route also in reach", testBridgePairedWire(t, declared))
	net.standingRoute(peer, "paired route only in the local ledger", testBridgePairedWire(t, localOnly))
	net.mustPost(net.owner, bridge.SignedType_SIGNED_BRIDGE_EGRESS, net.bridgeEgress(net.host.sidecarId,
		bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, &bridge.BridgeEgressBody{ExitSidecarIds: [][]byte{peer.sidecarId.Bytes()}, RequireDefaultEgress: true}))
	answer := testBridgePairedAnswer(t, net.networkId, peer.sidecarId, 0, declared)
	noReach := net.pairedLocal()
	noReach.AnswerServedRoutes = true
	compiled, rules := testBridgeCompile(t, net.view(), noReach)
	if testBridgePairedLinked(rules, peer.sidecarId) || len(compiled.ServedRoutes.Prefixes(peer.sidecarId)) != 0 {
		t.Fatal("a paired device's local filing supplied reach")
	}
	local := net.pairedLocal(answer)
	local.AnswerServedRoutes = true
	compiled, rules = testBridgeCompile(t, net.view(), local)
	for _, prefix := range []string{answer.Address + "/32", declared} {
		entry := testBridgeCompileEntry(rules, testBridgePairedWire(t, prefix))
		if links := entry.GetLinks(); len(links) != 1 || Id(links[0].GetTargetSidecarId()) != peer.sidecarId ||
			Id(links[0].GetTargetClientId()) != testBridgeCompileClientId(peer, 1) || len(links[0].GetTargetClientPublicKey()) != 0 {
			t.Fatalf("%s links through the wrong client: %v", prefix, entry)
		}
	}
	if testBridgeCompileEntry(rules, testBridgePairedWire(t, localOnly)) != nil ||
		!slices.Equal(compiled.ServedRoutes.Prefixes(peer.sidecarId), []netip.Prefix{netip.MustParsePrefix(declared)}) {
		t.Fatal("a subnet absent from checked reach remained routed")
	}
	if egress := rules.GetEgress(); !egress.GetRequireDefaultEgress() || len(egress.GetExits()) != 0 {
		t.Fatalf("the paired peer became a default exit or the required egress policy was lost: %v", egress)
	}
}

// The links of a paired device's VPN component are taken under the forwarding key that device's own answer states, since
// its Delegation is in no log of this island's. An answer that states none, one not routed, one two devices state and a
// key this island's own Delegations name give its identity none.
func TestBridgePairedForwardingKeyIsTheAnswers(t *testing.T) {
	net := newTestBridgePairedNet(t)
	phone, tablet := net.paired("paired phone"), net.paired("paired tablet")
	own := net.forward(net.peer, "own peer")
	key := func(label string) ([]byte, []byte) {
		return bytes.Repeat(testConfigId("delegation "+label).Bytes(), 2), testSigningKeyHash(testForwardingKey(label).PublicKey())
	}
	stated := func(device testConfigDevice, i int, delegationId []byte, keySha256 []byte) *BridgePairedPeer {
		answer := testBridgePairedAnswer(t, net.networkId, device.sidecarId, i)
		answer.ForwardDelegationId, answer.ForwardKeySha256 = delegationId, keySha256
		return answer
	}
	phoneId, phoneKey := key("phone")
	tabletId, tabletKey := key("tablet")
	elsewhere := stated(phone, 0, phoneId, phoneKey)
	elsewhere.Address = testBridgePairedAnswer(t, net.networkId, tablet.sidecarId, 0).Address
	for name, step := range map[string]struct {
		answers []*BridgePairedPeer
		phone   []byte
		tablet  []byte
	}{
		"each its own":                {answers: []*BridgePairedPeer{stated(phone, 0, phoneId, phoneKey), stated(tablet, 0, tabletId, tabletKey)}, phone: phoneKey, tablet: tabletKey},
		"none stated":                 {answers: []*BridgePairedPeer{stated(phone, 0, nil, nil), stated(tablet, 0, tabletId, tabletKey)}, tablet: tabletKey},
		"no answer":                   {answers: []*BridgePairedPeer{stated(tablet, 0, tabletId, tabletKey)}, tablet: tabletKey},
		"an answer refused":           {answers: []*BridgePairedPeer{elsewhere}},
		"one key stated by two":       {answers: []*BridgePairedPeer{stated(phone, 0, phoneId, phoneKey), stated(tablet, 0, tabletId, phoneKey)}},
		"one id stated by two":        {answers: []*BridgePairedPeer{stated(phone, 0, phoneId, phoneKey), stated(tablet, 0, phoneId, tabletKey)}},
		"the island's own Delegation": {answers: []*BridgePairedPeer{stated(phone, 0, own.id, phoneKey), stated(tablet, 0, tabletId, testSigningKeyHash(own.key.PublicKey()))}},
	} {
		compiled, _ := testBridgeCompile(t, net.view(), net.pairedLocal(step.answers...))
		for _, subject := range []struct {
			device testConfigDevice
			key    []byte
		}{{device: phone, key: step.phone}, {device: tablet, key: step.tablet}, {device: net.peer, key: testSigningKeyHash(own.key.PublicKey())}} {
			identity := testBridgeCompileIdentity(compiled.State, subject.device.sidecarId)
			if identity == nil || !bytes.Equal(identity.GetForwardKeySha256(), subject.key) || (len(identity.GetForwardDelegationId()) == 0) != (len(subject.key) == 0) {
				t.Errorf("%s: %s has %v, want the key %x", name, subject.device.sidecarId, identity, subject.key)
			}
		}
	}
	// a key replaced or withdrawn there is another answer here, which compiles again
	if a, b := stated(phone, 0, phoneId, phoneKey), stated(phone, 0, tabletId, tabletKey); sameBridgePairedPeer(a, b) || !sameBridgePairedPeer(a, a) {
		t.Error("an answer with another forwarding key reads as the same")
	}
}

// With no document a paired device's subject carries the dial row the member's own device has, by which a host opens a
// port the person exposed (§17.9's rule 1 asks for a row), and loses it with the pairing.
func TestBridgePairedDialsAnExposedPortWithNoDocument(t *testing.T) {
	net := newTestBridgePairedNet(t)
	phone, own := net.paired("paired phone"), net.ownDevice("own laptop")
	answer := testBridgePairedAnswer(t, net.networkId, phone.sidecarId, 0)
	implicit, _ := testImplicitAclRows(t)
	view := net.policyView(&testBridgePolicy{rows: implicit})
	_, rules := testBridgeCompile(t, view, net.pairedLocal(answer))
	rows, ownRows := testBridgeCompileSubject(rules, phone.sidecarId).GetDial(), testBridgeCompileSubject(rules, own.sidecarId).GetDial()
	if len(rows) == 0 || !reflect.DeepEqual(rows, ownRows) {
		t.Errorf("a paired device's dial rows are %v, the member's own device's %v", rows, ownRows)
	}
	local := net.pairedLocal(answer)
	local.RefusedPairedPeers = []Id{phone.sidecarId}
	_, rules = testBridgeCompile(t, view, local)
	if rows := testBridgeCompileSubject(rules, phone.sidecarId).GetDial(); len(rows) != 0 {
		t.Errorf("a refused paired device keeps the dial rows %v", rows)
	}
}

// A paired device that has claimed no address answers device SSH at the one its reach answer states, and has no address
// for anything else; with a claim, with no paired device, or on a hosted network it names none.
func TestBridgePairedUnclaimedDeviceAnswersSshWhereItSays(t *testing.T) {
	net := newTestBridgePairedNet(t)
	own := net.ownDevice("unclaimed laptop")
	local := func() *BridgeCompileLocal {
		local := net.pairedLocal()
		local.SidecarId, local.DedicatedHarness = own.sidecarId, true
		return local
	}
	if _, rules := testBridgeCompile(t, net.view(), local()); rules.GetPairedSshAddress() != 0 {
		t.Errorf("an unpaired device answers at %s", bridgeAddressOf(rules.GetPairedSshAddress()))
	}
	net.paired("paired phone")
	stated := func() (string, int) {
		block := &bridge.BridgeBlock{Ipv4Prefix: CommunityBridgeBlock(net.networkId)}
		address, i, err := pairReachAddress(net.networkId, own.sidecarId, &bridgeFileView{block: block, ledger: net.ledgerOf(net.log)})
		if err != nil {
			t.Fatal(err)
		}
		return address, i
	}
	address, i := stated()
	_, rules := testBridgeCompile(t, net.view(), local())
	if got := bridgeAddressOf(rules.GetPairedSshAddress()).String(); got != address || i != 0 || len(rules.GetAddresses()) != 0 {
		t.Errorf("the device answers at %s and holds %v, its answer states %s, i %d", got, rules.GetAddresses(), address, i)
	}
	hosted, unread := local(), local()
	hosted.Community, unread.DedicatedHarness = false, false
	for name, other := range map[string]*BridgeCompileLocal{"a hosted network's device": hosted, "a sink that reads no such field": unread} {
		if _, rules := testBridgeCompile(t, net.view(), other); rules.GetPairedSshAddress() != 0 {
			t.Errorf("%s is told an address it never claimed", name)
		}
	}
	net.mustPost(own, bridge.SignedType_SIGNED_BRIDGE_ADDRESS, net.bridgeAddress(own, rules.GetPairedSshAddress()))
	_, rules = testBridgeCompile(t, net.view(), local())
	if claimed, _ := stated(); claimed != address || rules.GetPairedSshAddress() != 0 ||
		len(rules.GetAddresses()) != 1 || bridgeAddressOf(rules.GetAddresses()[0]).String() != address {
		t.Errorf("a claimed device holds %v, answers at %d and states %s", rules.GetAddresses(), rules.GetPairedSshAddress(), claimed)
	}
	// while the claim's body waits for its key the device's address is not known, and it states none it would not answer at
	state := net.log.State()
	waiting := &bridgeFileView{block: &bridge.BridgeBlock{Ipv4Prefix: CommunityBridgeBlock(net.networkId)}, ledger: state.Bridge().Open(&BridgeLedgerReader{State: state})}
	if address, _, err := pairReachAddress(net.networkId, own.sidecarId, waiting); !errors.Is(err, ErrPairReachNoAddress) {
		t.Errorf("a device whose claim waits for its body states %q, %v", address, err)
	}
}

// A host whose island is paired with a phone, compiled with no document: its state while the pairing stands and once the
// phone is refused, and what a flow of the phone's own window to the host's SSH port carries.
type PairedHostFixture struct {
	Standing, Refused            *bridge.BridgeState
	Clock                        Clock
	NetworkId, HostId, PhoneId   Id
	PhoneClientId, OtherClientId Id
	Address                      netip.Addr
}

// A claimed host holds an address of its own, any other only the one it states to the phone.
func CompilePairedHost(t *testing.T, claimed bool) *PairedHostFixture {
	t.Helper()
	net := newTestBridgePairedNet(t)
	phone := net.paired("paired phone")
	own := net.ownDevice("own laptop")
	answer := testBridgePairedAnswer(t, net.networkId, phone.sidecarId, 0)
	implicit, _ := testImplicitAclRows(t)
	view := net.policyView(&testBridgePolicy{rows: implicit})
	host, other := net.host.sidecarId, own
	if !claimed {
		host, other = own.sidecarId, net.peer
	}
	local := net.pairedLocal(answer)
	local.SidecarId, local.DedicatedHarness = host, true
	standing, rules := testBridgeCompile(t, view, local)
	address := rules.GetPairedSshAddress()
	if claimed {
		address = rules.GetAddresses()[0]
	}
	if address == 0 {
		t.Fatal("the host answers its paired device nowhere")
	}
	local.RefusedPairedPeers = []Id{phone.sidecarId}
	refused, _ := testBridgeCompile(t, view, local)
	return &PairedHostFixture{
		Standing: standing.State, Refused: refused.State, Clock: &identityTestClock{current: time.UnixMilli(net.log.State().TimeMs())},
		NetworkId: net.networkId, HostId: host, PhoneId: phone.sidecarId,
		PhoneClientId: testBridgeCompileClientId(phone, 1), OtherClientId: testBridgeCompileClientId(other, 1),
		Address: netip.AddrFrom4([4]byte{byte(address >> 24), byte(address >> 16), byte(address >> 8), byte(address)}),
	}
}

// A live local drain wins the collision through its effective deadline. The paired route then takes the subnet
// even while the withdrawn local filing is retained by the ledger.
func TestBridgePairedSubnetsTakeOverAfterLocalDrain(t *testing.T) {
	net := newTestBridgePairedNet(t)
	peer := net.paired("bridge peer after drain")
	const subnet = "192.0.2.0/24"
	prefix := testBridgePairedWire(t, subnet)
	ruleId := net.standingRoute(net.peer, "draining local collision", prefix)
	net.mustPost(net.peer, bridge.SignedType_SIGNED_BRIDGE_WITHDRAW, net.bridgeWithdraw(ruleId, bridge.BridgeWithdrawMode_BRIDGE_WITHDRAW_MODE_DRAIN))
	deadline := net.timeMs + DefaultBridgeCompileSettings().DrainMinimum.Milliseconds()
	answer := testBridgePairedAnswer(t, net.networkId, peer.sidecarId, 0, subnet)
	check := func(at int64, want Id, drops []string) {
		t.Helper()
		// The fixture dates a sequenced entry one second after its statement time.
		net.timeMs = at - time.Second.Milliseconds()
		net.mustPost(net.host, bridge.SignedType_SIGNED_BRIDGE_EGRESS, net.bridgeEgress(net.host.sidecarId, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, nil))
		if rule := net.ledgerOf(net.log).Rule(ruleId); rule == nil || rule.Withdrawn == nil {
			t.Fatal("the local drain was not retained in the ledger")
		}
		_, rules := testBridgeCompile(t, net.view(), net.pairedLocal(answer))
		if targets := testBridgePairedTargets(testBridgeCompileEntry(rules, prefix)); !slices.Equal(targets, []Id{want}) {
			t.Fatalf("at %d from deadline: %v links %v, want %v", at-deadline, prefix, targets, want)
		}
		if got := testBridgePairedDrops(net.pairedCheck(answer)[0]); !slices.Equal(got, drops) {
			t.Fatalf("at %d from deadline: drops %v, want %v", at-deadline, got, drops)
		}
	}
	check(deadline-1, net.peer.sidecarId, []string{subnet + "=own"})
	check(deadline, peer.sidecarId, nil)
}

// Route row: an island's own route wins a prefix of a paired device's that overlaps it, which is dropped and reported,
// as is one in or around the block; of two paired devices' identical prefixes the earlier pairing's is kept; prefixes
// that only nest across two pairings both stand.
func TestBridgePairedOverlapDropped(t *testing.T) {
	net := newTestBridgePairedNet(t)
	own := testBridgePrefix(192, 0, 2, 0, 24)
	net.standingRoute(net.peer, "own site", own)
	earlier := net.paired("earlier pairing")
	later := net.paired("later pairing")
	answers := []*BridgePairedPeer{
		testBridgePairedAnswer(t, net.networkId, later.sidecarId, 0, "10.1.0.0/16", "10.2.0.0/16", "10.1.128.0/17"),
		testBridgePairedAnswer(t, net.networkId, earlier.sidecarId, 0, "192.0.2.128/25", "192.0.2.0/24", "10.1.0.0/16", "100.64.0.0/10", "192.0.0.0/8"),
	}
	compiled, rules := testBridgeCompile(t, net.view(), net.pairedLocal(answers...))
	for _, want := range []struct {
		prefix  string
		targets []Id
	}{
		{prefix: "192.0.2.0/24", targets: []Id{net.peer.sidecarId}},
		{prefix: "192.0.2.128/25"},
		{prefix: "192.0.0.0/8"},
		{prefix: "100.64.0.0/10"},
		{prefix: "10.1.0.0/16", targets: []Id{earlier.sidecarId}},
		{prefix: "10.2.0.0/16", targets: []Id{later.sidecarId}},
		{prefix: "10.1.128.0/17", targets: []Id{later.sidecarId}},
	} {
		if targets := testBridgePairedTargets(testBridgeCompileEntry(rules, testBridgePairedWire(t, want.prefix))); !slices.Equal(targets, want.targets) {
			t.Errorf("%s links %v, want %v", want.prefix, targets, want.targets)
		}
	}
	if !testBridgePairedAlarmed(compiled, SidecarBridgeAlarmBlockConflict, earlier.sidecarId) || !testBridgePairedAlarmed(compiled, SidecarBridgeAlarmBlockConflict, later.sidecarId) {
		t.Errorf("alarms %v", compiled.Alarms)
	}
	testBridgePairedNoValueAlarmed(t, compiled)

	routes := net.pairedCheck(answers...)
	if len(routes) != 2 || routes[0].SidecarId != earlier.sidecarId || routes[1].SidecarId != later.sidecarId {
		t.Fatalf("pairing order: %v", routes)
	}
	if drops := testBridgePairedDrops(routes[0]); !slices.Equal(drops, []string{"192.0.2.128/25=own", "192.0.2.0/24=own", "100.64.0.0/10=block", "192.0.0.0/8=own"}) {
		t.Errorf("the earlier pairing's drops %v", drops)
	}
	if drops := testBridgePairedDrops(routes[1]); !slices.Equal(drops, []string{"10.1.0.0/16=earlier_pairing"}) {
		t.Errorf("the later pairing's drops %v", drops)
	}
	if !slices.Equal(routes[0].Routes, []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}) {
		t.Errorf("the earlier pairing's routes %v", routes[0].Routes)
	}
}

// Routes row: a prefix that is no canonical IPv4 one, an exit and one past the compile's bound are dropped and
// reported, the rest standing.
func TestBridgePairedRoutesOutsideTheRowAreDropped(t *testing.T) {
	net := newTestBridgePairedNet(t)
	paired := net.paired("paired laptop")
	answer := testBridgePairedAnswer(t, net.networkId, paired.sidecarId, 0, "10.1.0.0/16", "10.4.0.1/16", "0.0.0.0/0", "2001:db8::/32", "a site", "10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16")
	local := net.pairedLocal(answer)
	local.Settings = &BridgeCompileSettings{DrainMinimum: DefaultBridgeCompileSettings().DrainMinimum, PairedRouteMaxCount: 7}
	compiled, rules := testBridgeCompile(t, net.view(), local)
	for prefix, linked := range map[string]bool{"10.1.0.0/16": true, "10.2.0.0/16": true, "10.3.0.0/16": false, "0.0.0.0/0": false, "10.4.0.0/16": false} {
		if entry := testBridgeCompileEntry(rules, testBridgePairedWire(t, prefix)); (entry != nil) != linked {
			t.Errorf("%s: %v", prefix, entry)
		}
	}
	if !testBridgePairedAlarmed(compiled, SidecarBridgeAlarmStateUnverified, paired.sidecarId) {
		t.Errorf("alarms %v", compiled.Alarms)
	}
	testBridgePairedNoValueAlarmed(t, compiled)
	if drops := testBridgePairedDrops(net.pairedCheck(answer)[0]); !slices.Equal(drops, []string{"10.4.0.1/16=malformed", "0.0.0.0/0=exit", "2001:db8::/32=malformed", "a site=malformed"}) {
		t.Errorf("drops %v", drops)
	}
}

// Route row: nothing of the paired device's island but the device. Another sidecar of that island, unadmitted here,
// is covered by the block's unassigned entry alone, whether its own answer is handed or the paired device's answer
// names it; a prefix in or around the block is dropped, and a stated address that is another sidecar's derivation
// refuses the answer whole.
func TestBridgePairedNoRouteToTheOtherIslandsSidecars(t *testing.T) {
	net := newTestBridgePairedNet(t)
	paired := net.paired("paired laptop")
	sibling := net.device("the paired laptop's island's other sidecar", net.ownerMemberId)
	siblingIpv4 := testBridgePairedIpv4(t, net.networkId, sibling.sidecarId, 0)
	pairedIpv4 := testBridgePairedIpv4(t, net.networkId, paired.sidecarId, 0)
	block := CommunityBridgeBlock(net.networkId)
	inside := bridgeAddressOf(siblingIpv4).String() + "/32"
	around := netip.PrefixFrom(bridgeAddressOf(siblingIpv4), 24).Masked().String()
	answers := []*BridgePairedPeer{
		testBridgePairedAnswer(t, net.networkId, paired.sidecarId, 0, inside, around, netip.PrefixFrom(bridgeAddressOf(block.GetAddress()), 16).String(), "10.1.0.0/16"),
		testBridgePairedAnswer(t, net.networkId, sibling.sidecarId, 0, "10.9.0.0/16"),
	}
	compiled, rules := testBridgeCompile(t, net.view(), net.pairedLocal(answers...))
	covering := testBridgePairedCovering(rules, siblingIpv4)
	if covering == nil || covering.GetKind() != bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_UNASSIGNED || covering.GetPrefix().GetLength() != 16 {
		t.Fatalf("the other sidecar's address is covered by %v", covering)
	}
	if testBridgePairedLinked(rules, sibling.sidecarId) || slices.Contains(compiled.LinkTargets, sibling.sidecarId) || testBridgeCompileEntry(rules, testBridgePairedWire(t, "10.9.0.0/16")) != nil {
		t.Fatal("a link to the paired device's island's other sidecar")
	}
	if targets := testBridgePairedTargets(testBridgeCompileEntry(rules, testBridgePairedHost(pairedIpv4))); !slices.Equal(targets, []Id{paired.sidecarId}) {
		t.Errorf("the paired device itself: %v", targets)
	}
	if targets := testBridgePairedTargets(testBridgeCompileEntry(rules, testBridgePairedWire(t, "10.1.0.0/16"))); !slices.Equal(targets, []Id{paired.sidecarId}) {
		t.Errorf("the paired device's route: %v", targets)
	}
	if !testBridgePairedAlarmed(compiled, SidecarBridgeAlarmBlockConflict, paired.sidecarId) {
		t.Errorf("alarms %v", compiled.Alarms)
	}
	if drops := testBridgePairedDrops(net.pairedCheck(answers...)[0]); len(drops) != 3 || !strings.HasSuffix(drops[0], "=block") || !strings.HasSuffix(drops[1], "=block") || !strings.HasSuffix(drops[2], "=block") {
		t.Errorf("drops %v", drops)
	}

	// the paired device stating its sibling's address
	stating := &BridgePairedPeer{SidecarId: paired.sidecarId, Address: bridgeAddressOf(siblingIpv4).String(), Derivation: 0, Routes: []string{"10.1.0.0/16"}}
	compiled, rules = testBridgeCompile(t, net.view(), net.pairedLocal(stating))
	if testBridgePairedLinked(rules, paired.sidecarId) || testBridgePairedCovering(rules, siblingIpv4).GetKind() != bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_UNASSIGNED {
		t.Error("a stated sibling's address is routed")
	}
	if !testBridgePairedAlarmed(compiled, SidecarBridgeAlarmStateUnverified, paired.sidecarId) {
		t.Errorf("alarms %v", compiled.Alarms)
	}
}

// Claim row: an address that is no derivation of the answering device's id, or not the derivation its answer names,
// refuses the answer whole: no /32, no route, alarm state_unverified; so do answers that disagree for one id. An
// answer of a sidecar this island holds unpaired, or a pairing since revoked, compiles nothing.
func TestBridgePairedForgedAddressRefused(t *testing.T) {
	net := newTestBridgePairedNet(t)
	paired := net.paired("paired laptop")
	stranger := testConfigId("a stranger")
	block := CommunityBridgeBlock(net.networkId).GetAddress()
	own0 := testBridgePairedIpv4(t, net.networkId, paired.sidecarId, 0)
	own1 := testBridgePairedIpv4(t, net.networkId, paired.sidecarId, 1)
	before, _ := testBridgeCompile(t, net.view(), net.local())
	answerAt := func(address string, i int) *BridgePairedPeer {
		return &BridgePairedPeer{SidecarId: paired.sidecarId, Address: address, Derivation: i, Routes: []string{"10.1.0.0/16"}}
	}
	forged := map[string]*BridgePairedPeer{
		"another derivation than it names": answerAt(bridgeAddressOf(own1).String(), 0),
		"another id's derivation":          answerAt(bridgeAddressOf(testBridgePairedIpv4(t, net.networkId, stranger, 0)).String(), 0),
		"another block":                    answerAt(bridgeAddressOf(block^0x00010000|own0&0xffff).String(), 0),
		"the upper /17":                    answerAt(bridgeAddressOf(own0|0x8000).String(), 0),
		"a derivation past 7":              answerAt(bridgeAddressOf(own0).String(), CommunityBridgeDerivationCount),
		"a negative derivation":            answerAt(bridgeAddressOf(own0).String(), -1),
		"no IPv4 address":                  answerAt("fd00::1", 0),
		"no address":                       answerAt("", 0),
	}
	for name, answer := range forged {
		compiled, rules := testBridgeCompile(t, net.view(), net.pairedLocal(answer))
		if testBridgePairedLinked(rules, paired.sidecarId) || testBridgeCompileEntry(rules, testBridgePairedWire(t, "10.1.0.0/16")) != nil {
			t.Errorf("%s: routed", name)
		}
		if !testBridgePairedAlarmed(compiled, SidecarBridgeAlarmStateUnverified, paired.sidecarId) {
			t.Errorf("%s: alarms %v", name, compiled.Alarms)
		}
		if compiled.Digest != before.Digest {
			t.Errorf("%s: the state changed", name)
		}
		testBridgePairedNoValueAlarmed(t, compiled)
		if routes := net.pairedCheck(answer); len(routes) != 1 || !errors.Is(routes[0].Refused, ErrBridgeAddressNotDerived) {
			t.Errorf("%s: %v", name, routes)
		}
	}

	// two answers for one id that disagree: neither is taken
	true0 := testBridgePairedAnswer(t, net.networkId, paired.sidecarId, 0, "10.1.0.0/16")
	true1 := testBridgePairedAnswer(t, net.networkId, paired.sidecarId, 1, "10.1.0.0/16")
	compiled, rules := testBridgeCompile(t, net.view(), net.pairedLocal(true0, true1))
	if testBridgePairedLinked(rules, paired.sidecarId) || !testBridgePairedAlarmed(compiled, SidecarBridgeAlarmStateUnverified, paired.sidecarId) {
		t.Errorf("disagreeing answers: %v", compiled.Alarms)
	}
	// a true answer stands at its derivation, the first or another
	if _, rules := testBridgeCompile(t, net.view(), net.pairedLocal(true1)); !slices.Equal(testBridgePairedTargets(testBridgeCompileEntry(rules, testBridgePairedHost(own1))), []Id{paired.sidecarId}) {
		t.Error("a true answer at derivation 1 is not routed")
	}

	// an island device with no bit 5 hands an answer: its own address stands, nothing else
	unpaired := testBridgePairedAnswer(t, net.networkId, net.peer.sidecarId, 0, "10.1.0.0/16")
	if compiled, _ := testBridgeCompile(t, net.view(), net.pairedLocal(unpaired)); compiled.Digest != before.Digest || len(compiled.Alarms) != 0 {
		t.Errorf("an unpaired device's answer: %v", compiled.Alarms)
	}
	// a pairing revoked compiles nothing
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(paired, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED))
	after, _ := testBridgeCompile(t, net.view(), net.local())
	if compiled, rules := testBridgeCompile(t, net.view(), net.pairedLocal(true0)); compiled.Digest != after.Digest || testBridgePairedLinked(rules, paired.sidecarId) {
		t.Error("an unpaired device's answer is routed")
	}
}

// Meet row: where a paired device's derived address is one this island's ledger holds, its own sidecar keeps it, the
// meeting is reported, and of the two the greater sidecar_id is the one that moves; the paired device's routes still
// run through it. A released address stays its tombstone's; of two paired devices' equal addresses the earlier
// pairing keeps it.
func TestBridgePairedMeetingMovesTheGreaterId(t *testing.T) {
	net := newTestBridgePairedNet(t)
	// two sidecars of this island, each holding the derived address of a paired device: one whose id is less than its
	// paired device's, one greater
	firstHolder := net.ownDevice("a holder")
	secondHolder := net.ownDevice("another holder")
	greaterPaired := net.paired(testBridgePairedLabel(t, "a greater pairing %d", func(sidecarId Id) bool { return 0 < sidecarId.Cmp(firstHolder.sidecarId) }))
	lesserPaired := net.paired(testBridgePairedLabel(t, "a lesser pairing %d", func(sidecarId Id) bool { return sidecarId.Cmp(secondHolder.sidecarId) < 0 }))
	greaterIpv4 := testBridgePairedIpv4(t, net.networkId, greaterPaired.sidecarId, 0)
	lesserIpv4 := testBridgePairedIpv4(t, net.networkId, lesserPaired.sidecarId, 0)
	net.mustPost(firstHolder, bridge.SignedType_SIGNED_BRIDGE_ADDRESS, net.bridgeAddress(firstHolder, greaterIpv4))
	net.mustPost(secondHolder, bridge.SignedType_SIGNED_BRIDGE_ADDRESS, net.bridgeAddress(secondHolder, lesserIpv4))
	answers := []*BridgePairedPeer{
		testBridgePairedAnswer(t, net.networkId, greaterPaired.sidecarId, 0, "10.1.0.0/16"),
		testBridgePairedAnswer(t, net.networkId, lesserPaired.sidecarId, 0, "10.2.0.0/16"),
	}
	compiled, rules := testBridgeCompile(t, net.view(), net.pairedLocal(answers...))
	for _, want := range []struct {
		prefix *bridge.BridgeIpv4Prefix
		target Id
	}{
		{prefix: testBridgePairedHost(greaterIpv4), target: firstHolder.sidecarId},
		{prefix: testBridgePairedHost(lesserIpv4), target: secondHolder.sidecarId},
		{prefix: testBridgePairedWire(t, "10.1.0.0/16"), target: greaterPaired.sidecarId},
		{prefix: testBridgePairedWire(t, "10.2.0.0/16"), target: lesserPaired.sidecarId},
	} {
		if targets := testBridgePairedTargets(testBridgeCompileEntry(rules, want.prefix)); !slices.Equal(targets, []Id{want.target}) {
			t.Errorf("%v links %v", want.prefix, targets)
		}
	}
	if !testBridgePairedAlarmed(compiled, SidecarBridgeAlarmBlockConflict, greaterPaired.sidecarId) || !testBridgePairedAlarmed(compiled, SidecarBridgeAlarmBlockConflict, lesserPaired.sidecarId) {
		t.Errorf("alarms %v", compiled.Alarms)
	}
	testBridgePairedNoValueAlarmed(t, compiled)
	routes := net.pairedCheck(answers...)
	moves := map[Id]BridgePairedMeeting{}
	for _, route := range routes {
		if route.Meeting == nil || route.Address.IsValid() {
			t.Fatalf("%v: no meeting", route.SidecarId)
		}
		moves[route.SidecarId] = *route.Meeting
	}
	if moves[greaterPaired.sidecarId] != (BridgePairedMeeting{HolderId: firstHolder.sidecarId, MoverId: greaterPaired.sidecarId}) {
		t.Errorf("the greater pairing's meeting %+v", moves[greaterPaired.sidecarId])
	}
	if moves[lesserPaired.sidecarId] != (BridgePairedMeeting{HolderId: secondHolder.sidecarId, MoverId: secondHolder.sidecarId}) {
		t.Errorf("the lesser pairing's meeting %+v", moves[lesserPaired.sidecarId])
	}

	// a released address: its tombstone keeps it
	released := net.ownDevice("a released holder")
	tombstoned := net.paired("a pairing that meets a tombstone")
	tombstonedIpv4 := testBridgePairedIpv4(t, net.networkId, tombstoned.sidecarId, 0)
	net.mustPost(released, bridge.SignedType_SIGNED_BRIDGE_ADDRESS, net.bridgeAddress(released, tombstonedIpv4))
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(released, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	tombstoneAnswer := testBridgePairedAnswer(t, net.networkId, tombstoned.sidecarId, 0)
	compiled, rules = testBridgeCompile(t, net.view(), net.pairedLocal(tombstoneAnswer))
	if covering := testBridgePairedCovering(rules, tombstonedIpv4); covering.GetKind() != bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_UNASSIGNED {
		t.Errorf("a tombstone's address is covered by %v", covering)
	}
	if meeting := net.pairedCheck(tombstoneAnswer)[0].Meeting; meeting == nil || !meeting.Released || meeting.HolderId != released.sidecarId {
		t.Errorf("the tombstone's meeting %+v", meeting)
	}
	if !testBridgePairedAlarmed(compiled, SidecarBridgeAlarmBlockConflict, tombstoned.sidecarId) {
		t.Errorf("alarms %v", compiled.Alarms)
	}

	// two paired devices whose first derivations are one address, as two labels' ids meet by the birthday bound: the
	// earlier pairing keeps it
	twins := func() [2]string {
		seen := map[uint32]string{}
		for n := range 100_000 {
			label := fmt.Sprintf("a twin pairing %d", n)
			hostBits, _ := CommunityBridgeAddress(net.networkId, testConfigId(label), 0)
			if first, found := seen[hostBits]; found {
				return [2]string{first, label}
			}
			seen[hostBits] = label
		}
		t.Fatal("no twins")
		return [2]string{}
	}()
	earlier, later := net.paired(twins[0]), net.paired(twins[1])
	twinIpv4 := testBridgePairedIpv4(t, net.networkId, earlier.sidecarId, 0)
	if twinIpv4 != testBridgePairedIpv4(t, net.networkId, later.sidecarId, 0) {
		t.Fatal("the twins' derivations differ")
	}
	twinAnswers := []*BridgePairedPeer{testBridgePairedAnswer(t, net.networkId, later.sidecarId, 0), testBridgePairedAnswer(t, net.networkId, earlier.sidecarId, 0)}
	compiled, rules = testBridgeCompile(t, net.view(), net.pairedLocal(twinAnswers...))
	if targets := testBridgePairedTargets(testBridgeCompileEntry(rules, testBridgePairedHost(twinIpv4))); !slices.Equal(targets, []Id{earlier.sidecarId}) {
		t.Errorf("the twins' address links %v", targets)
	}
	twinRoutes := net.pairedCheck(twinAnswers...)
	if len(twinRoutes) != 2 || twinRoutes[0].SidecarId != earlier.sidecarId || twinRoutes[1].Meeting == nil || !twinRoutes[1].Meeting.Paired ||
		twinRoutes[1].Meeting.HolderId != earlier.sidecarId || twinRoutes[1].Meeting.MoverId != bridgePairedMover(earlier.sidecarId, later.sidecarId) {
		t.Errorf("the twins: %+v", twinRoutes)
	}
	if !testBridgePairedAlarmed(compiled, SidecarBridgeAlarmBlockConflict, later.sidecarId) {
		t.Errorf("alarms %v", compiled.Alarms)
	}

	// an address this island holds for the paired device itself, an admin's assignment, is no meeting
	assigned := net.paired("an assigned pairing")
	assignedIpv4 := testBridgePairedIpv4(t, net.networkId, assigned.sidecarId, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_BRIDGE_ADDRESS, net.bridgeAddress(assigned, assignedIpv4))
	assignedAnswer := testBridgePairedAnswer(t, net.networkId, assigned.sidecarId, 0)
	compiled, rules = testBridgeCompile(t, net.view(), net.pairedLocal(assignedAnswer))
	if targets := testBridgePairedTargets(testBridgeCompileEntry(rules, testBridgePairedHost(assignedIpv4))); !slices.Equal(targets, []Id{assigned.sidecarId}) || testBridgePairedAlarmed(compiled, SidecarBridgeAlarmBlockConflict, assigned.sidecarId) {
		t.Errorf("the assigned pairing: %v %v", targets, compiled.Alarms)
	}
}

// Meet row's move, at the filer: on the island's Owner's device, for a person's confirmed command, where the paired
// device's sidecar_id is the lesser, the island's own sidecar's next free derivation is computed and held, nothing
// filed; where the paired device's is the greater its own island moves it, and any other origin, device or tier is
// refused before any act.
func TestBridgePairedMeetingSettleIsHeld(t *testing.T) {
	ctx := context.Background()
	world := newTestBridgeFileWorld(t, true)
	world.community()
	networkId := world.net.networkId
	world.heads.block = world.net.sign(world.net.owner, bridge.SignedType_SIGNED_BRIDGE_BLOCK, &bridge.BridgeBlock{Ipv4Prefix: CommunityBridgeBlock(networkId)})
	filing, err := world.filer.ClaimAddress(ctx, world.confirmed(), netip.Addr{})
	if err != nil {
		t.Fatal(err)
	}
	hostIpv4 := testBridgePairedIpv4(t, networkId, world.hostId, 0)
	if filing.Address != bridgeAddressOf(hostIpv4) {
		t.Fatalf("the host claimed %s", filing.Address)
	}
	meets := func(sidecarId Id) bool {
		hostBits, _ := CommunityBridgeAddress(networkId, sidecarId, 0)
		return hostBits == hostIpv4&0xffff
	}
	lesser := world.net.admitPaired(testBridgePairedLabel(t, "a lesser meeting %d", func(sidecarId Id) bool { return meets(sidecarId) && sidecarId.Cmp(world.hostId) < 0 }))
	greater := world.net.admitPaired(testBridgePairedLabel(t, "a greater meeting %d", func(sidecarId Id) bool { return meets(sidecarId) && 0 < sidecarId.Cmp(world.hostId) }))
	apart := world.net.admitPaired("a pairing that meets none")
	lesserAnswer := testBridgePairedAnswer(t, networkId, lesser.sidecarId, 0, "10.1.0.0/16")
	greaterAnswer := testBridgePairedAnswer(t, networkId, greater.sidecarId, 0)
	apartAnswer := testBridgePairedAnswer(t, networkId, apart.sidecarId, 0, "10.2.0.0/16")

	routes, err := world.filer.PairedRoutes(ctx, []*BridgePairedPeer{greaterAnswer, apartAnswer, lesserAnswer})
	if err != nil || len(routes) != 3 {
		t.Fatalf("paired routes %v %v", routes, err)
	}
	byId := map[Id]*BridgePairedRoute{}
	for _, route := range routes {
		byId[route.SidecarId] = route
	}
	if meeting := byId[lesser.sidecarId].Meeting; meeting == nil || meeting.HolderId != world.hostId || meeting.MoverId != world.hostId {
		t.Errorf("the lesser pairing's meeting %+v", meeting)
	}
	if meeting := byId[greater.sidecarId].Meeting; meeting == nil || meeting.HolderId != world.hostId || meeting.MoverId != greater.sidecarId {
		t.Errorf("the greater pairing's meeting %+v", meeting)
	}
	if route := byId[apart.sidecarId]; route.Meeting != nil || route.Address != bridgeAddressOf(testBridgePairedIpv4(t, networkId, apart.sidecarId, 0)) ||
		!slices.Equal(route.Routes, []netip.Prefix{netip.MustParsePrefix("10.2.0.0/16")}) {
		t.Errorf("the pairing apart %+v", route)
	}

	pin := world.net.log.State().Pin().GetVersion()
	move, err := world.filer.SettleAddressMeeting(ctx, world.confirmed(), lesserAnswer)
	if !errors.Is(err, ErrBridgeAddressMoveHeld) || !errors.Is(err, ErrBridgeFileRefused) || move == nil {
		t.Fatalf("the move: %+v %v", move, err)
	}
	next := 1
	for ; next < CommunityBridgeDerivationCount; next += 1 {
		if hostBits, _ := CommunityBridgeAddress(networkId, world.hostId, next); hostBits != hostIpv4&0xffff && !world.ledger().HostBitsTaken(hostBits) {
			break
		}
	}
	want := BridgeAddressMove{SidecarId: world.hostId, PeerId: lesser.sidecarId, From: 0, To: next, FromAddress: bridgeAddressOf(hostIpv4), ToAddress: bridgeAddressOf(testBridgePairedIpv4(t, networkId, world.hostId, next))}
	if *move != want {
		t.Errorf("the move %+v, want %+v", *move, want)
	}
	if world.net.log.State().Pin().GetVersion() != pin || world.ledger().Address(world.hostId).HostBits != hostIpv4&0xffff {
		t.Fatal("the held move filed")
	}

	refusals := map[string]struct {
		origin *BridgeFileOrigin
		answer *BridgePairedPeer
		want   error
	}{
		"the greater id is the paired device's": {origin: world.confirmed(), answer: greaterAnswer, want: ErrBridgeFileRefused},
		"no meeting":                            {origin: world.confirmed(), answer: apartAnswer, want: ErrBridgeFileRefused},
		"a forged answer":                       {origin: world.confirmed(), answer: &BridgePairedPeer{SidecarId: lesser.sidecarId, Address: bridgeAddressOf(hostIpv4).String(), Derivation: 1}, want: ErrBridgeAddressNotDerived},
		"a device this island holds unpaired":   {origin: world.confirmed(), answer: testBridgePairedAnswer(t, networkId, world.laptop.sidecarId, 0), want: ErrBridgeFileRefused},
		"MCP":                                   {origin: world.mcp(), answer: lesserAnswer, want: ErrSidecarActMode},
		"a hook":                                {origin: &BridgeFileOrigin{Act: SidecarActHook}, answer: lesserAnswer, want: ErrSidecarActMode},
		"no answer":                             {origin: world.confirmed(), want: ErrBridgeFileRefused},
	}
	for name, refusal := range refusals {
		move, err := world.filer.SettleAddressMeeting(ctx, refusal.origin, refusal.answer)
		if move != nil || !errors.Is(err, refusal.want) || errors.Is(err, ErrBridgeAddressMoveHeld) {
			t.Errorf("%s: %+v %v", name, move, err)
		}
	}
	if world.net.log.State().Pin().GetVersion() != pin {
		t.Fatal("a refusal filed")
	}

	// a member's device, no Owner's
	member := newTestBridgeFileWorld(t, false)
	member.community()
	member.heads.block = member.net.sign(member.net.owner, bridge.SignedType_SIGNED_BRIDGE_BLOCK, &bridge.BridgeBlock{Ipv4Prefix: CommunityBridgeBlock(member.net.networkId)})
	if move, err := member.filer.SettleAddressMeeting(ctx, member.confirmed(), lesserAnswer); move != nil || !errors.Is(err, ErrBridgeFileRefused) || errors.Is(err, ErrBridgeAddressMoveHeld) {
		t.Errorf("a member's device: %+v %v", move, err)
	}
	// Pro: no device is paired, and nothing settles
	pro := newTestBridgeFileWorld(t, true)
	if routes, err := pro.filer.PairedRoutes(ctx, []*BridgePairedPeer{lesserAnswer}); err != nil || len(routes) != 0 {
		t.Errorf("Pro's paired routes %v %v", routes, err)
	}
	if move, err := pro.filer.SettleAddressMeeting(ctx, pro.confirmed(), lesserAnswer); move != nil || !errors.Is(err, ErrBridgeFileRefused) {
		t.Errorf("Pro: %+v %v", move, err)
	}
}

// Tiers row: on Pro and Team the compile is as before, byte for byte, whatever a host hands; on Community a host that
// hands none compiles as before; and where the block in force is not the derived one, nothing of a paired device is
// routed, the state unchanged, and the island is told once.
func TestBridgePairedNoneCompilesAsBefore(t *testing.T) {
	net := newTestBridgePairedNet(t)
	paired := net.paired("paired laptop")
	answer := testBridgePairedAnswer(t, net.networkId, paired.sidecarId, 0, "10.1.0.0/16")
	before, _ := testBridgeCompile(t, net.view(), net.local())
	pro := net.local()
	pro.PairedPeers = []*BridgePairedPeer{answer}
	if compiled, _ := testBridgeCompile(t, net.view(), pro); compiled.Digest != before.Digest || !reflect.DeepEqual(compiled.Alarms, before.Alarms) {
		t.Error("Pro's compile changed")
	}
	if compiled, _ := testBridgeCompile(t, net.view(), net.pairedLocal()); compiled.Digest != before.Digest || !reflect.DeepEqual(compiled.Alarms, before.Alarms) {
		t.Error("a Community compile with none handed changed")
	}
	if compiled, _ := testBridgeCompile(t, net.view(), net.pairedLocal(answer)); compiled.Digest == before.Digest {
		t.Error("the answer compiled nothing")
	}

	chosen := newTestBridgeCompileNet(t)
	chosenPaired := chosen.paired("paired laptop")
	chosenAnswer := testBridgePairedAnswer(t, chosen.networkId, chosenPaired.sidecarId, 0, "10.1.0.0/16")
	chosenBefore, _ := testBridgeCompile(t, chosen.view(), chosen.local())
	compiled, rules := testBridgeCompile(t, chosen.view(), chosen.pairedLocal(chosenAnswer))
	if compiled.Digest != chosenBefore.Digest || testBridgePairedLinked(rules, chosenPaired.sidecarId) {
		t.Error("a paired device is routed under a block that is not the derived one")
	}
	if !testBridgePairedAlarmed(compiled, SidecarBridgeAlarmBlockConflict, Id{}) || len(compiled.Alarms) != 1 {
		t.Errorf("alarms %v", compiled.Alarms)
	}
}

// The reach answer as the compile takes it: its address, derivation and routes, a copy, the sockets left out.
func TestBridgePairedPeerOfAReachAnswer(t *testing.T) {
	peerId := testConfigId("paired laptop")
	reach := &PairReach{
		Address: "100.90.1.2", Derivation: 1, Routes: []string{"10.1.0.0/16"}, Sockets: []*PairReachSocket{{}},
		ForwardDelegationId: []byte{1}, ForwardKeySha256: []byte{2},
	}
	peer := BridgePairedPeerOf(peerId, reach)
	if !reflect.DeepEqual(peer, &BridgePairedPeer{
		SidecarId: peerId, Address: "100.90.1.2", Derivation: 1, Routes: []string{"10.1.0.0/16"}, ForwardDelegationId: []byte{1}, ForwardKeySha256: []byte{2},
	}) {
		t.Fatalf("%+v", peer)
	}
	reach.Routes[0] = "10.2.0.0/16"
	if peer.Routes[0] != "10.1.0.0/16" {
		t.Error("the answer's routes are shared")
	}
	if BridgePairedPeerOf(peerId, nil) != nil {
		t.Error("no answer made a peer")
	}
}

// A backend that answers the paired devices beside its listing.
type testBridgePairedBackend struct {
	DaemonBridgeBackend
	routes []*BridgePairedRoute
	err    error
}

func (self *testBridgePairedBackend) List(ctx context.Context) (*DaemonBridgeList, error) {
	return &DaemonBridgeList{State: "enforcing_document", Block: "100.90.0.0/16", Addresses: []string{"100.90.3.9"}}, nil
}

func (self *testBridgePairedBackend) PairedRoutes(ctx context.Context) ([]*BridgePairedRoute, error) {
	return self.routes, self.err
}

// `ur bridge`'s listing: bridge.status lists the paired devices as the bridge routes them, with what is dropped or met
// and whose answer is refused, ids and this network's own addresses alone; a backend whose read fails, or answers
// none, still lists the rest, with none paired.
func TestBridgePairedListedInStatus(t *testing.T) {
	ctx := context.Background()
	routed, met, refused, holder := testConfigId("routed"), testConfigId("met"), testConfigId("refused"), testConfigId("holder")
	backend := &testBridgePairedBackend{routes: []*BridgePairedRoute{
		{SidecarId: routed, Address: netip.MustParseAddr("100.90.1.2"), Routes: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}, Dropped: []*BridgePairedDrop{{Prefix: "192.0.2.0/24", Reason: BridgePairedDropOwn}}},
		{SidecarId: met, Derivation: 2, Meeting: &BridgePairedMeeting{HolderId: holder, MoverId: met}},
		{SidecarId: refused, Refused: ErrBridgeAddressNotDerived},
	}}
	bridges, err := NewDaemonBridges(ctx, &DaemonBridgesArgs{
		Backend: func(ctx context.Context, networkId Id, running *Sidecar) (DaemonBridgeBackend, error) {
			return backend, nil
		},
		Listen: func(args *DaemonLocalListenArgs) (*DaemonLocalListener, error) {
			return nil, errors.New("no listener in this test")
		},
		Clock: RealClock{},
		Log:   NewNoopLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer bridges.Close()
	networkId := testConfigId("network")
	status, err := bridges.Status(ctx, networkId, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []*DaemonBridgePaired{
		{SidecarId: routed, Address: "100.90.1.2", Routes: []string{"10.1.0.0/16"}, Dropped: []*DaemonBridgePairedDrop{{Prefix: "192.0.2.0/24", Reason: "own"}}},
		{SidecarId: met, Derivation: 2, MeetsSidecarId: &holder, MoverSidecarId: &met},
		{SidecarId: refused, Refused: true},
	}
	if !reflect.DeepEqual(status.List.Paired, want) || status.List.State != "enforcing_document" {
		t.Fatalf("the listing %+v", status.List)
	}
	encoded, err := json.Marshal(status)
	if err != nil || !bytes.Contains(encoded, []byte(`"paired":[`)) || !bytes.Contains(encoded, []byte(`"mover_sidecar_id"`)) {
		t.Fatalf("%s %v", encoded, err)
	}

	backend.err = errors.New("no state yet")
	if status, err := bridges.Status(ctx, networkId, nil); err != nil || status.List.Paired != nil || status.List.State != "enforcing_document" {
		t.Errorf("a failed read: %+v %v", status, err)
	}
	backend.err, backend.routes = nil, nil
	status, err = bridges.Status(ctx, networkId, nil)
	if err != nil || status.List.Paired != nil {
		t.Fatalf("none answered: %+v %v", status, err)
	}
	if encoded, _ := json.Marshal(status); bytes.Contains(encoded, []byte(`"paired"`)) {
		t.Errorf("none answered lists a key: %s", encoded)
	}
}
