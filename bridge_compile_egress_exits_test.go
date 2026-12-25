//go:build !ios_extension && !sidecar_http

// The exits of an egress spec in the bridge compile (§17.9's egress spec: a subject's default route goes to an approved
// exit, or nowhere). The compute exits fixture's agents advertise an exit in force, one draining, one reset and one
// suspended, on the same ledger the egress reads.

package sidecar

import (
	"bytes"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Files the owner's egress spec for the laptop: exits, by body.
func (self *testBridgeComputeExitsNet) egressBy(body *bridge.BridgeEgressBody) {
	self.t.Helper()
	self.mustPost(self.owner, bridge.SignedType_SIGNED_BRIDGE_EGRESS, self.bridgeEgress(self.host.sidecarId, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, body))
}

// The view under policy, whose helper compiles no statement, with the bridge rows of the net's log, the egress mode last
// signed among them.
func (self *testBridgeComputeExitsNet) egressPolicyView(policy *testBridgePolicy) *testBridgeCompileView {
	self.t.Helper()
	policy.rows.Bridge = bytes.Clone(self.log.State().aclRows.GetBridge())
	if len(policy.rows.Bridge) == 0 {
		self.t.Fatal("the log holds no bridge rows")
	}
	return self.policyView(policy)
}

// The targets of rules' egress exits, in order.
func testBridgeEgressTargets(rules *bridge.BridgeRules) []Id {
	targets := []Id{}
	for _, link := range rules.GetEgress().GetExits() {
		targets = append(targets, Id(link.GetTargetSidecarId()))
	}
	return targets
}

// Under a document the laptop's exits are those whose hook lets it out: tag:exit's agents with an exit route in force,
// and the one whose route drains, marked draining so live connections keep it and new ones leave it; neither the one
// that closed its exit nor the suspended one, which would refuse every connection it was given. An exit no rule lets the
// laptop leave by is none, so ur tun has no exit to take the host's default route for.
func TestEgressExitsAreTheApprovedOnesASubjectMayUse(t *testing.T) {
	net := newTestBridgeComputeExitsNet(t)
	net.egressBy(&bridge.BridgeEgressBody{ExitTagId: net.exitTag.Bytes(), RequireDefaultEgress: true})
	policy := testBridgeCompilePolicy(t, net.log.State(), net.networkId, `{
		"tagOwners":{"tag:exit":["autogroup:admin"]},
		"grants":[{"src":["autogroup:member"],"dst":["autogroup:internet"],"via":["tag:exit"],"allow":["route"]}]
	}`, map[string]Id{"exit": net.exitTag})
	// the policy helper compiles no statement, so the suspension the fixture signed goes in beside its rules
	policy.rows.Suspensions = slices.Clone(net.log.State().aclRows.GetSuspensions())
	if len(policy.rows.Suspensions) != 1 {
		t.Fatal("no suspension in the compiled policy")
	}
	_, rules := testBridgeCompile(t, net.egressPolicyView(policy), net.local())
	exitA, exitB, draining := net.agents["exit a"].sidecarId, net.agents["exit b"].sidecarId, net.agents["draining"].sidecarId
	want := []Id{exitA, exitB, draining}
	slices.SortFunc(want, Id.Cmp)
	if got := testBridgeEgressTargets(rules); !slices.Equal(got, want) {
		t.Fatalf("the laptop's exits %v, want %v", got, want)
	}
	for _, link := range rules.GetEgress().GetExits() {
		target := Id(link.GetTargetSidecarId())
		if drains := link.GetDrainingSince() != 0; drains != (target == draining) || drains != (link.GetDrainUntil() != 0) || len(link.GetRuleId()) == 0 {
			t.Errorf("the link to %s: %v", target, link)
		}
		if ruleId := net.exitRuleIds[target]; ruleId != nil && !bytes.Equal(link.GetRuleId(), ruleId) {
			t.Errorf("the link to %s names route %x, want %x", target, link.GetRuleId(), ruleId)
		}
	}

	// the desktop advertises an approved exit, and no rule sends the laptop out through it
	net.egressBy(&bridge.BridgeEgressBody{ExitSidecarIds: [][]byte{net.peer.sidecarId.Bytes()}, RequireDefaultEgress: true})
	_, rules = testBridgeCompile(t, net.egressPolicyView(policy), net.local())
	if egress := rules.GetEgress(); egress.GetMode() != bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS || !egress.GetRequireDefaultEgress() || len(egress.GetExits()) != 0 {
		t.Errorf("an exit no rule names: %v", egress)
	}
}

// With no document every standing exit passes an untagged laptop (§17.6's rule 4), so a spec's exits are links whatever
// they advertise, none of them draining, but for a suspended one, which refuses it.
func TestEgressExitsWithNoDocumentNeedNoRoute(t *testing.T) {
	net := newTestBridgeComputeExitsNet(t)
	net.egressBy(&bridge.BridgeEgressBody{ExitTagId: net.exitTag.Bytes()})
	_, rules := testBridgeCompile(t, net.view(), net.local())
	want := []Id{}
	for _, label := range []string{"exit a", "exit b", "draining", "reset"} {
		want = append(want, net.agents[label].sidecarId)
	}
	slices.SortFunc(want, Id.Cmp)
	if got := testBridgeEgressTargets(rules); !slices.Equal(got, want) {
		t.Fatalf("the laptop's exits %v, want %v", got, want)
	}
	for _, link := range rules.GetEgress().GetExits() {
		if target := Id(link.GetTargetSidecarId()); link.GetDrainingSince() != 0 || !bytes.Equal(link.GetRuleId(), net.exitRuleIds[target]) {
			t.Errorf("the link to %s: %v", target, link)
		}
	}
}

// Two exits served by one client are one link, and the standing one is it whichever is met first: a link that drains
// takes no new connection, so keeping that one would leave the laptop with no exit.
func TestEgressExitsOfOneClientKeepTheStandingOne(t *testing.T) {
	net := newTestBridgeComputeExitsNet(t)
	policy := testBridgeCompilePolicy(t, net.log.State(), net.networkId, `{
		"tagOwners":{"tag:exit":["autogroup:admin"]},
		"grants":[{"src":["autogroup:member"],"dst":["autogroup:internet"],"via":["tag:exit"],"allow":["route"]}]
	}`, map[string]Id{"exit": net.exitTag})
	draining := net.agents["draining"]
	// exits compile in the order of their ids: the draining one second, then first
	if draining.sidecarId.Cmp(net.agents["exit a"].sidecarId) < 0 || net.agents["exit b"].sidecarId.Cmp(draining.sidecarId) < 0 {
		t.Fatal("the draining exit does not sort between exit a and exit b, so one order is not compiled")
	}
	for _, label := range []string{"exit a", "exit b"} {
		standing := net.agents[label]
		// the later binding of the standing exit names the client that serves the draining one
		clientId := testBridgeCompileClientId(draining, 1)
		net.bindings.Record(&BridgeBinding{
			SidecarId: standing.sidecarId, ClientId: clientId, ClientPublicKey: clientId.Bytes(), IdentityPublicKey: standing.publicKey(),
			Generation: 2, Signed: append(clientId.Bytes(), standing.sidecarId.Bytes()...),
		}, time.UnixMilli(testConfigStartMs))
		exitIds := [][]byte{draining.sidecarId.Bytes(), standing.sidecarId.Bytes()}
		slices.SortFunc(exitIds, bytes.Compare)
		net.egressBy(&bridge.BridgeEgressBody{ExitSidecarIds: exitIds})
		_, rules := testBridgeCompile(t, net.egressPolicyView(policy), net.local())
		links := rules.GetEgress().GetExits()
		if len(links) != 1 || Id(links[0].GetTargetSidecarId()) != standing.sidecarId || links[0].GetDrainingSince() != 0 || !bytes.Equal(links[0].GetTargetClientId(), clientId.Bytes()) {
			t.Errorf("%s and a draining exit of the same client: %v", label, links)
		}
	}
}
