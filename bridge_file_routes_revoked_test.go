//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

// What `ur bridge` lists of a peer that was revoked.

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// `ur bridge` lists a peer's exposed network while the peer stands, and no longer once it is revoked, whose rule no
// compile takes.
func TestBridgeFilerListsNoRuleOfARevokedSidecar(t *testing.T) {
	world := newTestBridgeFileWorld(t, false)
	ledger := newTestBridgeLedgerNetOver(t, world.net)
	route := bridge.SignedType_SIGNED_BRIDGE_ROUTE
	ledger.mustPost(world.laptop, route, ledger.bridgeRoute(world.laptop, testBridgeRuleId("office"), testBridgeSubnet(testBridgePrefix(10, 1, 0, 0, 16), "a")))
	listed, err := world.filer.ListRules(t.Context())
	if err != nil || len(listed) != 1 || listed[0].Owner != world.laptop.sidecarId {
		t.Fatalf("the listing of a standing peer's rule: %d rules, %v", len(listed), err)
	}

	world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		world.net.revocation(world.laptop, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	listed, err = world.filer.ListRules(t.Context())
	if err != nil || len(listed) != 0 {
		t.Fatalf("the listing after its revocation: %d rules, %v", len(listed), err)
	}
}
