//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The other part of TestARemovalByAnItAdminRotatesTheSocketKeyInTheNextHeadThatMay, on the legs that have a bridge: the
// removal that an IT admin's laptop signs tells the bridge to end what the removed device had open.
func TestARemovalByAnItAdminIsADenialForTheBridge(t *testing.T) {
	team, laptop := testSocketKeyItTeam(t)
	colleague := team.admitMemberDevice("colleague")
	removal := &bridge.SidecarRevoke{
		Header: team.header(), SidecarId: colleague.sidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED,
	}
	team.mustPost(laptop, bridge.SignedType_SIGNED_SIDECAR_REVOKE, removal)
	denial, ok := bridgeStatementDenial(bridge.SignedType_SIGNED_SIDECAR_REVOKE, testConfigMarshal(t, removal))
	if !ok || !bytes.Equal(denial.Id, colleague.sidecarId.Bytes()) {
		t.Fatal("the removal is no denial for the bridge")
	}
}
