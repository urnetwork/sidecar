//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// A Team scope's first binding as a device files it, through its own config writer and log.

package sidecar_test

import (
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// An admin binds a scope to a member who joined after the newest base's fold: the binding goes through a head folded
// through the tip, whose rows hold the member (MERGE-14).
func TestSaveTeamScopeBindsAMemberJoinedSinceTheFold(t *testing.T) {
	world := newTestWriterWorld(t)
	world.started()
	joined, err := world.admitMember("joined member")
	if err != nil {
		t.Fatal(err)
	}
	client := world.client()
	if state := world.caughtUp(client); state.Base().GetFoldedThrough() >= joined.GetVersion() {
		t.Fatalf("the base folds through %d, past the joining at %d", state.Base().GetFoldedThrough(), joined.GetVersion())
	}
	world.writer(world.owner, client, nil, 0, sidecartest.NewFakeClock(world.clock.Now()))
	running := sidecar.NewReseedNetworkTestDevice(t, client, world.owner.sidecarId).Sidecar
	memberId := testWriterId("joined member")
	filed, err := running.SaveTeamScope(world.ctx, &sidecar.TeamScopeBinding{Label: "design", MemberId: memberId}, sidecar.SidecarActConfirmed)
	if err != nil || filed.MemberId != memberId {
		t.Fatalf("bind the scope: %+v, %v", filed, err)
	}
	if scope, found := world.caughtUp(client).TeamScope("design"); !found || scope.MemberId != memberId {
		t.Errorf("the log holds the scope %+v, %t", scope, found)
	}
}
