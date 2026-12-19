//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// MAILDNS-16. A TLSA answer on local membership, a Team receiver and an ordinary TLS publisher never
// qualify. The admitted device, scope table and matching signed rule must come from the same snapshot.
func TestAclMailPolicyReceiver(t *testing.T) {
	world := newAclMailWorld(t)
	network := world.networkId
	fixture := world.fixture
	receiver := world.receiver
	member := fixture.admission(receiver).MemberId
	fixture.rule([]Id{fixture.sidecarAtom(world.other)}, []*protocol.AclTarget{{PublicName: "tls/443/mta-sts"}}, protocol.AclAction_ACL_ACTION_LISTEN)
	states := world.view.states.(*aclContractTestStates)
	if world.view.MayReceiveMailPolicy(network, receiver, aclTestNow) {
		t.Fatal("no configuration")
	}
	install := func(parked bool, scope bool) {
		t.Helper()
		config := &ConfigState{networkId: network, n: fixture.position, aclRows: fixture.rows, members: fixture.view.members, sidecars: map[Id]*bridge.SidecarRow{}}
		for id, device := range fixture.view.sidecars {
			config.sidecars[id] = &bridge.SidecarRow{
				SidecarId: id.Bytes(), MemberId: device.MemberId.Bytes(), AdmittedAt: device.Row.GetAdmittedAt(),
				Capabilities: device.Row.GetCapabilities(), AdmissionSigners: device.Row.GetAdmissionSigners(),
			}
		}
		if scope {
			config.teamScopes = []*bridge.TeamScopeRow{{Label: "sales", MemberId: member.Bytes()}}
		}
		if parked {
			config.sidecars[receiver].ParkedAt = config.n
		}
		acl, err := config.Acl()
		if err != nil {
			t.Fatal(err)
		}
		states.install(network, acl)
		states.snapshots[network].Config = config
	}
	install(false, false)
	before, _ := states.asked()
	if !world.view.MayReceiveMailPolicy(network, receiver, aclTestNow) {
		t.Fatal("receiver with a live grant refused")
	}
	if after, _ := states.asked(); after != before+1 {
		t.Fatal("crossed snapshots")
	}
	for _, id := range []Id{world.other, world.sender, world.scopeReceiver, NewId(), {}} {
		if world.view.MayReceiveMailPolicy(network, id, aclTestNow) {
			t.Fatalf("unexpected policy authority for %v", id)
		}
	}
	if world.view.MayReceiveMailPolicy(NewId(), receiver, aclTestNow) {
		t.Fatal("wrong network")
	}
	states.snapshots[network].Config = &ConfigState{networkId: network}
	if world.view.MayReceiveMailPolicy(network, receiver, aclTestNow) {
		t.Fatal("mixed snapshots")
	}
	install(false, true)
	if world.view.MayReceiveMailPolicy(network, receiver, aclTestNow) {
		t.Fatal("scope receiver with network grant")
	}
	install(true, false)
	if world.view.MayReceiveMailPolicy(network, receiver, aclTestNow) {
		t.Fatal("parked receiver")
	}
	world.view.states = &aclGateLocalTestStates{aclContractTestStates: states, local: map[Id]bool{network: true}}
	if !world.view.MayReceiveByScopeLabel(network, AclSidecarSubject(receiver), "", aclTestNow).Allowed ||
		world.view.MayReceiveMailPolicy(network, receiver, aclTestNow) {
		t.Fatal("a local-store TLSA gate authorized a custom policy")
	}
}
