//go:build sidecar_testhooks

package evsservice

import (
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A new registration after the first scan advances the durable revision even after its pending write settles.
// The older scan must leave the arrival open so the newly registered witness can reach its signed head.
func TestMigrateWholeWitnessRegistrationRacingSealLeavesReplayOpen(t *testing.T) {
	world := newMergeArrivalFixture(t)
	check := world.check
	body := world.sourceOnlyPush(check.refId, 0, sidecar.EvsChainStart(check.repoId, check.refId))
	statement, err := sidecar.ParseEvsStatement(body.GetStatement())
	if err != nil {
		t.Fatal(err)
	}
	chain := sidecar.EvsChainNext(sidecar.EvsChainStart(check.repoId, check.refId), sidecar.Id(statement.Push.GetPushId()), statement.Sha256)
	raw, err := sidecar.SignEvsMoved(sidecar.EvsMovedSign(checkTestSign(check.otherKey, world.adminId)), &sidecar.EvsMovedArgs{
		RepoId: check.repoId, RefId: check.refId, Version: 1, Chain: chain,
		MigrationId: world.migrationId, SourceGenesisSha256: world.genesis[:], Auth: check.auth.Pin(),
	})
	if err != nil {
		t.Fatal(err)
	}
	world.migrationId = testId("whole witness arriving after the scan")
	world.wholeArriving()
	path := "/migrate?migration=" + sidecar.EvsKeyId(world.migrationId)
	world.bindWhole(path, 1)
	atBarrierOnce(t, BarrierWholeWitnessBeforeSeal, barrierRepoKey(check.repoId), func() {
		world.requireCommitted(world.call(world.token, http.MethodPost, path+"&prior_witness=stage", &protocol.EvsMigrateRequest{Moved: raw}), 1)
	})
	requireRefusal(t, world.activate(), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE)
	held := world.repoObject()
	if held.GetState() != protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING || held.GetMigrationWitnessRevision() != 1 ||
		len(held.GetMigrationWitnessUpdate()) != 0 {
		t.Fatalf("the completed registration was lost or sealed too early: %v", held)
	}
	world.requireCommitted(world.call(world.token, http.MethodPost, path+"&prior_version=1", body), 1)
	if result := world.activate(); result.Code != http.StatusOK {
		t.Fatalf("activate with the recovered witness: %d %s", result.Code, refusalOf(t, result).GetCode())
	}
}

// A second replica can finish a registered witness while the first is paused, without reserving another revision.
func TestMigrateWholeWitnessActivationHelpsAPausedRegistration(t *testing.T) {
	world := newMergeArrivalFixture(t)
	check := world.check
	plan := world.kept()
	world.create(plan, "whole arrival head")
	push := world.reseedBody(plan)
	world.requireCommitted(world.take(&protocol.EvsMigrateRequest{Statement: push.GetStatement(), Payload: push.GetPayload()}), 1)
	raw := world.fileBoundary(world.genesis[:])
	world.migrationId = testId("whole witness paused after its registration")
	world.wholeArriving()
	path := "/migrate?migration=" + sidecar.EvsKeyId(world.migrationId)
	world.bindWhole(path, 1)
	atBarrierOnce(t, BarrierWholeWitnessRegistered, barrierRepoKey(check.repoId), func() {
		held := world.repoObject()
		if len(held.GetMigrationWitnessUpdate()) != sidecar.EvsWholeWitnessUpdateByteCount {
			t.Fatal("the witness lacked a pending reservation")
		}
		if result := world.activate(); result.Code != http.StatusOK {
			t.Fatalf("activate while the registration owner is paused: %d %s", result.Code, refusalOf(t, result).GetCode())
		}
	})
	// The delayed owner may itself see activation already stand. Its exact bytes still remain canonical.
	world.call(world.token, http.MethodPost, path+"&prior_witness=stage", &protocol.EvsMigrateRequest{Moved: raw})
	if state := world.repoObject(); state.GetState() != protocol.EvsRepoState_EVS_REPO_ACTIVE ||
		state.GetMigrationWitnessRevision() != 0 || state.GetMovedGkmFloor() != 1 {
		t.Fatalf("activation did not settle the registered witness: %v", state)
	}
}
