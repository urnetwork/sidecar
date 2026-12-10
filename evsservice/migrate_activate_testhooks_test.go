//go:build sidecar_testhooks

package evsservice

import (
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A replay of a previously absent ref passed its fresh arrival check and paused before its first head CAS.
// Activation fences its version-zero registration before opening reads.
func TestMigrateSealFencesInFlightFirstHistoryCommit(t *testing.T) {
	world := newMergeArrivalFixture(t)
	repoId, refId := world.check.repoId, world.check.refId
	world.requireCommitted(world.take(world.sourceOnlyPush(refId, 0, sidecar.EvsChainStart(repoId, refId))), 1)
	world.requireCommitted(world.take(&protocol.EvsMigrateRequest{Moved: world.fileBoundary(world.genesis[:])}), 1)
	otherRef := testId("ref with an in-flight first version")
	body := world.sourceOnlyPush(otherRef, 0, sidecar.EvsChainStart(repoId, otherRef))
	key := barrierRefKey(repoId, otherRef)
	reached := atBarrierOnce(t, BarrierPushStep6Before, key, func() {
		if recorder := world.activate(); recorder.Code != http.StatusOK {
			t.Fatalf("activate: %d %s", recorder.Code, refusalOf(t, recorder).GetCode())
		}
	})
	requireRefusal(t, world.take(body), http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
	if *reached != 1 {
		t.Fatalf("the concurrent replay reached step 6 %d times", *reached)
	}
	head, err := world.engine.heads.ReadCluster(world.ctx, world.cluster, repoId, otherRef)
	if err != nil || head.Version() != 0 || head.Head.GetFence() == 0 {
		t.Fatalf("the unvouched ref after activation: %v, %v", head, err)
	}
}

// A new version can commit after the preliminary boundary check but before the close CAS. The second scan keeps
// the repo sealed until the authorized driver files a boundary that covers the winning version.
func TestMigrateSealRechecksTheBoundaryOnResume(t *testing.T) {
	world := newMergeArrivalFixture(t)
	repoId, refId := world.check.repoId, world.check.refId
	world.requireCommitted(world.take(world.sourceOnlyPush(refId, 0, sidecar.EvsChainStart(repoId, refId))), 1)
	world.requireCommitted(world.take(&protocol.EvsMigrateRequest{Moved: world.fileBoundary(world.genesis[:])}), 1)
	head := world.head()
	next := world.sourceOnlyPush(refId, 1, [32]byte(head.Head.GetChain()))
	atBarrierOnce(t, BarrierRepoCasBefore, barrierRepoKey(repoId), func() {
		world.requireCommitted(world.take(next), 2)
	})
	requireRefusal(t, world.activate(), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE)
	if state := world.repoObject().GetState(); state != protocol.EvsRepoState_EVS_REPO_MERGE_SEALED {
		t.Fatalf("the changed head left the repo in %s", state)
	}
	requireRefusal(t, world.call(world.token, http.MethodGet, "/refs", nil), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING)
	requireRefusal(t, world.take(next), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING)
	world.requireCommitted(world.take(&protocol.EvsMigrateRequest{Moved: world.fileBoundary(world.genesis[:])}), 2)
	if recorder := world.activate(); recorder.Code != http.StatusOK {
		t.Fatalf("activate after refiling: %d %s", recorder.Code, refusalOf(t, recorder).GetCode())
	}
}
