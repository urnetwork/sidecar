//go:build !sidecar_http && !ios_extension

// §8.11's share where the policy of one of its networks, or of both, is its own devices' (owner decision 816, D-ACL-26):
// api holds no rows of that half, so the gate's verdict asks for api's share row, while the half of a network whose
// policy api holds still stands or falls by its rows.

package sidecar

import (
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Puts the policies of networkIds with their own devices: with no head row, or, with one that still stands, as a plan's
// end leaves it until the grace pass.
func (self *aclShareTestWorld) devicesHold(headStands bool, networkIds ...Id) {
	heads := map[Id]uint64{self.xId: 1, self.yId: 1}
	for _, networkId := range networkIds {
		if headStands {
			self.states.setLocal(networkId, true)
		} else {
			delete(heads, networkId)
		}
	}
	self.heads.set(heads, nil)
}

// Whichever network's devices hold its policy, the pair is a share's exactly when the row binds the two; without the
// row it is judged as before.
func TestAclShareWithDevicesPolicyIsTheRowsToDecide(t *testing.T) {
	for _, headStands := range []bool{false, true} {
		for _, c := range []struct {
			name    string
			hold    func(world *aclShareTestWorld) []Id
			outcome AclContractOutcome
			reason  AclContractReason
		}{
			{name: "x", hold: func(world *aclShareTestWorld) []Id { return []Id{world.xId} }, outcome: AclContractAllow, reason: AclContractReasonPublic},
			{name: "y", hold: func(world *aclShareTestWorld) []Id { return []Id{world.yId} }, outcome: AclContractSkip, reason: AclContractReasonNoHead},
			{name: "both", hold: func(world *aclShareTestWorld) []Id { return []Id{world.xId, world.yId} }, outcome: AclContractSkip, reason: AclContractReasonNoHead},
		} {
			world := newAclShareTestWorld()
			world.devicesHold(headStands, c.hold(world)...)
			gate := world.gate(t)
			verdict := aclContractDecide(gate, world.source(), world.destination(), false)
			if !verdict.NeedsShareRow() || verdict.Shared() || verdict.Outcome != c.outcome || verdict.Reason != c.reason {
				t.Errorf("%s, head standing %t: %+v", c.name, headStands, verdict)
			}
			if source, destination := verdict.ShareRowHalves(); source != (c.name != "x") || destination != (c.name != "y") {
				t.Errorf("%s, head standing %t: the halves no policy holds: %t, %t", c.name, headStands, source, destination)
			}
			if unbound := verdict.ShareRow(false); unbound.NeedsShareRow() || unbound.Shared() || unbound.Outcome != c.outcome || unbound.Reason != c.reason {
				t.Errorf("%s, head standing %t, no row: %+v", c.name, headStands, unbound)
			}
			if bound := verdict.ShareRow(true); bound.NeedsShareRow() || !bound.Shared() || bound.Class != AclContractClassData {
				t.Errorf("%s, head standing %t, a row: %+v", c.name, headStands, bound)
			}
		}
	}

	// both policies at api: the rows tell, and no row of api's share table is asked
	world := newAclShareTestWorld()
	verdict := aclContractDecide(world.gate(t), world.source(), world.destination(), false)
	if verdict.NeedsShareRow() || !verdict.ShareRow(false).Shared() {
		t.Errorf("both policies at api: %+v", verdict)
	}
}

// The half api holds is not the row's to give: a missing rule or a hard deny there leaves the pair to the Public rule, and
// nothing asks for the row, as for any pair no share could cover.
func TestAclShareRowNeverStandsForAPolicyApiHolds(t *testing.T) {
	yHolds := func(world *aclShareTestWorld) { world.devicesHold(false, world.yId) }
	xHolds := func(world *aclShareTestWorld) { world.devicesHold(false, world.xId) }
	for _, c := range []struct {
		name      string
		edit      func(world *aclShareTestWorld)
		ends      func(world *aclShareTestWorld, source *AclContractEnd, destination *AclContractEnd)
		companion bool
	}{
		{name: "y's rule is missing", edit: func(world *aclShareTestWorld) {
			xHolds(world)
			world.y.rows.Rules = slices.DeleteFunc(world.y.rows.Rules, func(rule *protocol.AclRule) bool { return rule == world.yRule })
		}},
		{name: "x's rule is missing", edit: func(world *aclShareTestWorld) {
			yHolds(world)
			world.x.rows.Rules = slices.DeleteFunc(world.x.rows.Rules, func(rule *protocol.AclRule) bool { return rule == world.xRule })
		}},
		{name: "y suspended its device", edit: func(world *aclShareTestWorld) {
			xHolds(world)
			world.y.rows.Suspensions = append(world.y.rows.Suspensions, &protocol.AclSuspension{Subject: world.a.Bytes(), SuspendId: NewId().Bytes()})
		}},
		{name: "x revoked its device", edit: func(world *aclShareTestWorld) {
			yHolds(world)
			world.x.admission(world.b).Row.RevokedAt = world.x.next()
		}},
		{name: "a halted source", edit: yHolds, ends: func(world *aclShareTestWorld, source *AclContractEnd, destination *AclContractEnd) {
			source.Deny = AclReasonAbuseHalt
		}},
		{name: "a companion", edit: yHolds, companion: true},
		{name: "a client bound to no sidecar", edit: xHolds, ends: func(world *aclShareTestWorld, source *AclContractEnd, destination *AclContractEnd) {
			destination.SidecarId = Id{}
		}},
		{name: "a client no owner row marks", edit: xHolds, ends: func(world *aclShareTestWorld, source *AclContractEnd, destination *AclContractEnd) {
			destination.SidecarHeld = false
		}},
		{name: "a source the facts cannot tell", edit: yHolds, ends: func(world *aclShareTestWorld, source *AclContractEnd, destination *AclContractEnd) {
			source.SidecarId = Id{}
		}},
		{name: "one network", edit: yHolds, ends: func(world *aclShareTestWorld, source *AclContractEnd, destination *AclContractEnd) {
			destination.NetworkId = world.yId
		}},
	} {
		world := newAclShareTestWorld()
		c.edit(world)
		gate := world.gate(t)
		source, destination := world.source(), world.destination()
		if c.ends != nil {
			c.ends(world, &source, &destination)
		}
		if verdict := aclContractDecide(gate, source, destination, c.companion); verdict.NeedsShareRow() || verdict.ShareRow(true).Shared() {
			t.Errorf("%s: %+v", c.name, verdict)
		}
	}

	// a network api holds the policy of and has not loaded covers nothing, and is asked to load
	cold := newAclShareTestWorld()
	cold.devicesHold(false, cold.yId)
	coldGate, _, _ := newAclContractTestGate(t, cold.states, cold.heads)
	if verdict := aclContractDecide(coldGate, cold.source(), cold.destination(), false); verdict.NeedsShareRow() {
		t.Errorf("x not loaded: %+v", verdict)
	}
	if _, changed := cold.states.asked(); !slices.Contains(changed, cold.xId) {
		t.Errorf("x was not asked to load: %v", changed)
	}
}

// A share is no Public contract by its row either: a device in egress none and one that declares no egress reach a share
// that the row binds, and are refused without it.
func TestAclShareRowIsReadBeforeThePublicRefusals(t *testing.T) {
	world := newAclShareTestWorld()
	world.devicesHold(false, world.xId)
	egress, err := proto.Marshal(&bridge.BridgeRows{Egress: []*bridge.BridgeEgressRow{{Subject: world.a.Bytes(), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE}}})
	if err != nil {
		t.Fatal(err)
	}
	world.y.rows.Bridge = egress
	gate := world.gate(t)
	declared := world.source()
	declared.DeclaresNoEgress = true
	for name, source := range map[string]AclContractEnd{"a source in none": world.source(), "a declared source": declared} {
		verdict := aclContractDecide(gate, source, world.destination(), false)
		if verdict.Outcome != AclContractRefuse || verdict.ShareRow(false).Outcome != AclContractRefuse {
			t.Errorf("%s with no share: %+v", name, verdict)
		}
		if !verdict.ShareRow(true).Shared() {
			t.Errorf("%s with a share: %+v", name, verdict)
		}
	}
}

// Asking for the row allocates nothing, as every decision (§22.5's gate).
func TestAclShareRowDecideAllocatesNothing(t *testing.T) {
	world := newAclShareTestWorld()
	world.devicesHold(false, world.xId)
	gate := world.gate(t)
	request := &AclContractRequest{Source: world.source(), Destination: world.destination()}
	if !gate.Decide(request, aclTestNow).NeedsShareRow() {
		t.Fatal("the case is not what it says")
	}
	if allocations := testing.AllocsPerRun(100, func() { gate.Decide(request, aclTestNow) }); 0 < allocations {
		t.Errorf("a decision allocates %v", allocations)
	}
}
