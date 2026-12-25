//go:build sidecar_testhooks

package evsservice

import (
	"bytes"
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

// A new version can commit after the preliminary boundary check but before the close CAS. The second scan keeps the repo
// sealed: it opens only as what its own device filed before the merge entry, and a boundary that covers the winning
// version changes nothing about that.
func TestMigrateSealRechecksTheBoundaryOnResume(t *testing.T) {
	world := newMergeArrivalFixture(t)
	repoId, refId := world.check.repoId, world.check.refId
	world.requireCommitted(world.take(world.sourceOnlyPush(refId, 0, sidecar.EvsChainStart(repoId, refId))), 1)
	world.requireCommitted(world.take(&protocol.EvsMigrateRequest{Moved: world.fileBoundary(world.genesis[:])}), 1)
	head := world.head()
	next := world.sourceOnlyPush(refId, 1, [32]byte(head.Head.GetChain()))
	path := world.activationPath(world.activationDigest())
	if filed := world.call(world.token, http.MethodPut, path, nil); filed.Code != http.StatusOK {
		t.Fatalf("file what the copy opens as: %d %s", filed.Code, refusalOf(t, filed).GetCode())
	}
	atBarrierOnce(t, BarrierRepoCasBefore, barrierRepoKey(repoId), func() {
		world.requireCommitted(world.take(next), 2)
	})
	requireRefusal(t, world.call(world.token, http.MethodPost, path, nil), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE)
	if state := world.repoObject().GetState(); state != protocol.EvsRepoState_EVS_REPO_MERGE_SEALED {
		t.Fatalf("the changed head left the repo in %s", state)
	}
	requireRefusal(t, world.call(world.token, http.MethodGet, "/refs", nil), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING)
	requireRefusal(t, world.take(next), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING)
	world.requireCommitted(world.take(&protocol.EvsMigrateRequest{Moved: world.fileBoundary(world.genesis[:])}), 2)
	requireRefusal(t, world.activate(), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE)
	requireRefusal(t, world.call(world.token, http.MethodPost, path, nil), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE)
	if state := world.repoObject().GetState(); state != protocol.EvsRepoState_EVS_REPO_MERGE_SEALED {
		t.Fatalf("the refiled boundary left the repo in %s", state)
	}
}

// Another replica can finish a paused witness write before it opens the repo. The first replica still has only
// the original ETag, which has already settled.
func TestMigrateActivationSettlesAPausedWitnessReplacement(t *testing.T) {
	world := newMergeArrivalFixture(t)
	repoId, refId := world.check.repoId, world.check.refId
	world.requireCommitted(world.take(world.sourceOnlyPush(refId, 0, sidecar.EvsChainStart(repoId, refId))), 1)
	world.requireCommitted(world.take(&protocol.EvsMigrateRequest{Moved: world.fileBoundary(world.genesis[:])}), 1)
	current := world.appendState(world.check.signingKey, []sidecar.Id{world.check.signerId, world.check.otherId}, world.adminId)
	world.retainGroupForm()
	world.check.authLog.Retain(current.Pin().GetVersion())
	replacement := world.fileBoundary(world.genesis[:])
	reached := atBarrierOnce(t, BarrierMigrateWitnessPutBefore, barrierRefKey(repoId, refId), func() {
		if len(world.repoObject().GetMigrationWitnessUpdate()) == 0 {
			t.Fatal("the replacement has no durable reservation")
		}
		if recorder := world.activate(); recorder.Code != http.StatusOK {
			t.Fatalf("activate during a paused replacement: %d %s", recorder.Code, refusalOf(t, recorder).GetCode())
		}
	})
	world.requireCommitted(world.take(&protocol.EvsMigrateRequest{Moved: replacement}), 1)
	if *reached != 1 || world.repoObject().GetState() != protocol.EvsRepoState_EVS_REPO_ACTIVE {
		t.Fatal("the paused replacement did not settle before activation")
	}
	read := world.read(world.token, &protocol.EvsReadRequest{RefId: refId.Bytes(), Fresh: true})
	if len(read.objects) != 1 || !bytes.Equal(read.objects[0].GetBody(), replacement) {
		t.Fatal("the ref lost the settled witness")
	}
}
