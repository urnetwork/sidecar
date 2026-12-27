//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The approval gate ur.io's page installs (page_approval_gate.go).

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// ur.io's page files its own outward calls for its person (SITE-3): a gate stands once the page is a full member device,
// and only then. A page whose admission is revoked files nothing more.
func TestPageInstallsItsOwnApprovalGate(t *testing.T) {
	_, _, net, _ := newTestMemberTeamScope(t)
	memberId, laptop := net.consentedMember("a member with a page")
	// the page's row, as the member's laptop admits a browser: no capability of its own
	device := net.device("the member's page", memberId)
	net.admitDevice(laptop, device, 0)
	core, replica, _ := newTestConnectionReplica(t, testConnectionStatusReplicaArgs{running: true}, net, memberId, device)
	replica.follower.aclEngine = NewAclEngine(device.sidecarId, nil, nil, nil)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: [][]byte{memberId.Bytes()},
	})
	action := func() *SidecarAction {
		return &SidecarAction{Kind: SidecarActionMail, Canonical: []byte("a synthetic page action"), Risk: SidecarRiskNormal}
	}
	if err := core.Authorize(t.Context(), action(), nil); !errors.Is(err, ErrSidecarGateDenied) {
		t.Fatalf("with no gate, an outward call: %v", err)
	}
	if _, err := replica.InstallPageApprovalGate(t.Context()); !errors.Is(err, ErrSidecarApprovalNotEligible) {
		t.Fatalf("a page that is no member device installed a gate: %v", err)
	}

	replica.pageConfigWrites = true
	remove, err := replica.InstallPageApprovalGate(t.Context())
	if err != nil || remove == nil {
		t.Fatalf("install the page's gate: %v", err)
	}
	gate, err := core.ApprovalGate()
	if err != nil {
		t.Fatal(err)
	}
	if states, err := gate.args.States(); err != nil || states == nil {
		t.Fatalf("the page's gate reads no state: %v", err)
	}
	if again, err := replica.InstallPageApprovalGate(t.Context()); err != nil || again != nil {
		t.Fatalf("a second gate was installed over the page's: %v", err)
	}

	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(device, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	if states, err := gate.args.States(); err == nil {
		t.Fatalf("a revoked page's gate still reads a state: %v", states)
	}
	remove()
	if err := core.Authorize(t.Context(), action(), nil); !errors.Is(err, ErrSidecarGateDenied) {
		t.Fatalf("after the gate's removal, an outward call: %v", err)
	}
}
