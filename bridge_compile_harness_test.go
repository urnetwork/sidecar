//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"net/netip"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The explicit consumer opt-in, including a consumer that has not yet
// enabled the new parser.
type testBridgeHarnessReader bool

// Specify receiver support independently of the network settings.
func (self testBridgeHarnessReader) SupportsDedicatedHarness() bool { return bool(self) }

// Real signed admission, address filing, consent and direct client
// bindings feed the production compiler on both sides.
func testBridgeHarnessNetwork(t *testing.T) (*testEnclaveNet, *testBridgeCompileNet, testConfigDevice) {
	t.Helper()
	ledger := newTestBridgeLedgerNet(t)
	ledger.source.settings[[sha256.Size]byte(testConfigHeadSha256(2))] = &protocol.ServiceSettings{AuthFeatures: uint32(AuthFeatureEnclaves)}
	member, sponsor := ledger.consentedMember("sponsor")
	tip := ledger.n
	if ledger.foldLedger(tip, nil) != tip || !ledger.log.State().AuthFeatureOn(AuthFeatureEnclaves) {
		t.Fatal("missing consent or measured role")
	}
	net := &testEnclaveNet{testConfigNet: ledger.testConfigNet, member: member, sponsorDevice: sponsor}
	host := net.incarnation("private measured host")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(host, net.member, testConfigId("measured host")))
	net.mustPost(host, bridge.SignedType_SIGNED_BRIDGE_ADDRESS, net.bridgeAddress(host, testBridgeIpv4(100, 80, 3, 9)))
	compile := &testBridgeCompileNet{testBridgeLedgerNet: ledger, host: net.sponsorDevice, peer: host, bindings: NewBridgeBindingCache(7*24*time.Hour, 16)}
	compile.blockFile = compile.sign(net.owner, bridge.SignedType_SIGNED_BRIDGE_BLOCK, testBridgeCompileBlock())
	for _, device := range []testConfigDevice{net.sponsorDevice, net.owner, host} {
		compile.bind(device, 1)
	}
	return net, compile, host
}

// The optional witnesses must not widen either ordinary rules or the
// general delegation signer. Old and unknown sinks get the prior bytes.
func TestBridgeHarnessPrivateCompilation(t *testing.T) {
	net, compile, host := testBridgeHarnessNetwork(t)
	local, view := compile.local(), compile.view()
	before, old := testBridgeCompile(t, view, local)
	if bridgeSupportsDedicatedHarness(struct{}{}) || bridgeSupportsDedicatedHarness(nil) || bridgeSupportsDedicatedHarness(testBridgeHarnessReader(false)) ||
		len(old.GetHarnessTargets())+len(old.GetHarnessCallers()) != 0 || slices.Contains(before.LinkTargets, host.sidecarId) {
		t.Fatal("ordinary or older reader has enclave reach")
	}
	local.DedicatedHarness = bridgeSupportsDedicatedHarness(testBridgeHarnessReader(true))
	sender, rules := testBridgeCompile(t, view, local)
	if len(rules.GetHarnessTargets()) != 1 || len(rules.GetHarnessCallers()) != 0 || slices.Contains(sender.LinkTargets, host.sidecarId) {
		t.Fatalf("private sender reach incorrect: %d targets, %d callers", len(rules.GetHarnessTargets()), len(rules.GetHarnessCallers()))
	}
	ordinary := proto.CloneOf(rules)
	ordinary.HarnessTargets = nil
	if !proto.Equal(ordinary, old) || !slices.Equal(sender.LinkTargets, before.LinkTargets) {
		t.Fatal("ordinary routes changed")
	}
	addr, link, err := dedicatedHarnessRoute(sender, host.sidecarId)
	if err != nil || addr.String() != "100.80.3.9:22" || !bytes.Equal(link.GetTargetSidecarId(), host.sidecarId.Bytes()) || len(link.GetTargetMemberId()) != 0 {
		t.Fatalf("private target failed: %v %v", addr, err)
	}
	if _, err := pageOverlayLink(sender, host.sidecarId, addr.Addr()); err == nil {
		t.Fatal("public overlay inherited private route")
	}
	if _, _, err := dedicatedHarnessRoute(sender, net.owner.sidecarId); err == nil {
		t.Fatal("target substitution")
	}
	if _, err := new(PageOverlay).authorizedLink(sender, host.sidecarId, netip.MustParseAddr("100.80.3.9")); err == nil {
		t.Fatal("unbound window acquired a dedicated link")
	}
	local.SidecarId = net.owner.sidecarId
	_, other := testBridgeCompile(t, view, local)
	if len(other.GetHarnessTargets()) != 0 {
		t.Fatal("unrelated owner acquired sponsor authority")
	}
	local.SidecarId = host.sidecarId
	receiver, atHost := testBridgeCompile(t, view, local)
	callers := atHost.GetHarnessCallers()
	if len(callers) != 1 || len(atHost.GetHarnessTargets()) != 0 || len(atHost.GetSubjects()) != 0 || len(receiver.State.GetIdentities()) != 1 ||
		!bytes.Equal(callers[0].GetSidecarId(), net.sponsorDevice.sidecarId.Bytes()) || len(callers[0].GetClientIds()) != 1 ||
		len(callers[0].GetDial()) != 1 || callers[0].GetDial()[0].GetExpires() != view.state.SidecarRow(host.sidecarId).GetNotAfter() ||
		len(receiver.State.GetIdentities()[0].GetForwardKeySha256()) != 0 {
		t.Fatal("receiver did not keep the sole sponsor and expiry")
	}
	local.DedicatedHarness = false
	_, legacy := testBridgeCompile(t, view, local)
	if len(legacy.GetHarnessCallers()) != 0 || len(legacy.GetSubjects()) != 0 {
		t.Fatal("legacy receiver got caller rights")
	}
	local.DedicatedHarness = true
	local.Bindings = nil
	_, missing := testBridgeCompile(t, view, local)
	if len(missing.GetHarnessCallers()) != 0 {
		t.Fatal("caller without a direct binding")
	}
	local.SidecarId = net.sponsorDevice.sidecarId
	_, missing = testBridgeCompile(t, view, local)
	if len(missing.GetHarnessTargets()) != 0 {
		t.Fatal("target without a direct binding")
	}
}

// Activation is a separate proof. Only the exact active caller gets a
// binding, ending at the earlier of approval and incarnation expiry.
func TestBridgeHarnessRequestedCompilation(t *testing.T) {
	net, compile, host := testBridgeHarnessNetwork(t)
	state, id := testHarnessActivated(t, net, host.sidecarId, time.UnixMilli(net.timeMs))
	view, local := compile.view(), compile.local()
	view.state, view.acl = state, testConsentReplayAcl(t, state)
	local.DedicatedHarness = true
	local.SidecarId = net.owner.sidecarId
	_, sender := testBridgeCompile(t, view, local)
	if len(sender.GetHarnessTargets()) != 1 {
		t.Fatal("approved caller missing private target")
	}
	local.SidecarId = net.sponsorDevice.sidecarId
	_, other := testBridgeCompile(t, view, local)
	if len(other.GetHarnessTargets()) != 0 {
		t.Fatal("implicit grant leaked into explicit policy")
	}
	local.SidecarId = host.sidecarId
	_, receiver := testBridgeCompile(t, view, local)
	callers := receiver.GetHarnessCallers()
	if len(callers) != 1 || !bytes.Equal(callers[0].GetSidecarId(), net.owner.sidecarId.Bytes()) ||
		!bytes.Equal(callers[0].GetDial()[0].GetGrantId(), id) || callers[0].GetDial()[0].GetExpires() != net.timeMs+time.Minute.Milliseconds() {
		t.Fatal("caller lost exact grant scope or expiry")
	}
}

// Under an access policy with the attach rule a sponsor's device and its enclave reach each other's private endpoint as
// without a policy, for no longer than the incarnation stands. Without the rule neither does, and nobody else ever.
func TestBridgeHarnessAttachRuleCompilation(t *testing.T) {
	net, compile, host := testBridgeHarnessNetwork(t)
	local := compile.local()
	local.DedicatedHarness = true
	for _, rules := range [][]*protocol.AclRule{{testAclAttachRule()}, nil} {
		view := compile.view()
		rows := aclRowsCopy(testConsentReplayAcl(t, net.log.State()).rows)
		rows.HasDocument, rows.Rules = true, rules
		acl, err := NewAclState(rows, net.log.State())
		if err != nil {
			t.Fatal(err)
		}
		view.acl = acl
		local.SidecarId = net.sponsorDevice.sidecarId
		_, sender := testBridgeCompile(t, view, local)
		local.SidecarId = net.owner.sidecarId
		_, other := testBridgeCompile(t, view, local)
		local.SidecarId = host.sidecarId
		_, receiver := testBridgeCompile(t, view, local)
		targets, callers := sender.GetHarnessTargets(), receiver.GetHarnessCallers()
		if len(targets) != len(rules) || len(callers) != len(rules) || len(other.GetHarnessTargets()) != 0 {
			t.Fatalf("%d rules: the sponsor reaches %d, the host takes %d, another %d", len(rules), len(targets), len(callers), len(other.GetHarnessTargets()))
		}
		if len(rules) == 0 {
			continue
		}
		reach := callers[0].GetDial()[0]
		if !bytes.Equal(callers[0].GetSidecarId(), net.sponsorDevice.sidecarId.Bytes()) || len(reach.GetGrantId()) != 0 ||
			reach.GetExpires() != view.state.SidecarRow(host.sidecarId).GetNotAfter() {
			t.Fatalf("the host's caller: %v", callers[0])
		}
	}
}

// Under a document the sponsor's own ssh rule opens the private route at both
// ends, and opens none to another member.
func TestBridgeHarnessDocumentCompilation(t *testing.T) {
	net, compile, host := testBridgeHarnessNetwork(t)
	for _, c := range []struct {
		rules []string
		count int
	}{{count: 0}, {rules: []string{sshEnclaveSponsorRule}, count: 1}} {
		state, policy := testSshEnclaveDocument(t, net.log.State(), testSshEnclaveGrants(nil, c.rules...))
		view, local := compile.view(), compile.local()
		view.state, view.acl, view.aclLocal = state, testConsentReplayAcl(t, state), policy
		local.DedicatedHarness = true
		if _, sender := testBridgeCompile(t, view, local); len(sender.GetHarnessTargets()) != c.count {
			t.Errorf("%d rules give the sponsor %d targets", len(c.rules), len(sender.GetHarnessTargets()))
		}
		local.SidecarId = host.sidecarId
		if _, receiver := testBridgeCompile(t, view, local); len(receiver.GetHarnessCallers()) != c.count {
			t.Errorf("%d rules give the enclave %d callers", len(c.rules), len(receiver.GetHarnessCallers()))
		}
		local.SidecarId = net.owner.sidecarId
		if _, other := testBridgeCompile(t, view, local); len(other.GetHarnessTargets()) != 0 {
			t.Error("another member's device got a target")
		}
	}
}
