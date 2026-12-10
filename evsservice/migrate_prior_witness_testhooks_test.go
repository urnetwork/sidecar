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
	requireRefusal(t, world.activateWhole(), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE)
	held := world.repoObject()
	if held.GetState() != protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING || held.GetMigrationWitnessRevision() != 1 ||
		len(held.GetMigrationWitnessUpdate()) != 0 {
		t.Fatalf("the completed registration was lost or sealed too early: %v", held)
	}
	world.requireCommitted(world.call(world.token, http.MethodPost, path+"&prior_version=1", body), 1)
	if result := world.activateWhole(); result.Code != http.StatusOK {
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
		if result := world.activateWhole(); result.Code != http.StatusOK {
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

// The repo's first write chooses its placement mode, even when the other mode already placed the same repo id.
func TestMigrateWholeWitnessPlacementSettlesARacingOrdinaryPut(t *testing.T) {
	for _, trial := range []struct {
		name      string
		pause     string
		win       string
		wantState protocol.EvsRepoState
	}{
		{name: "whole", win: "whole-", wantState: protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING},
		{name: "ordinary", pause: "whole-", wantState: protocol.EvsRepoState_EVS_REPO_ARRIVING},
	} {
		t.Run(trial.name, func(t *testing.T) {
			fixture := newEvsFixture(t)
			repoId := testId("racing arrival")
			admin := testId("racing arrival admin")
			fixture.projectRepo(repoId, admin)
			token := fixture.token(admin, repoScope(repoId, "admin"))
			base := "/evs/v1/repos/" + sidecar.EvsKeyId(repoId) + "?migration="
			id := sidecar.EvsKeyId(testId("racing arrival move"))
			atBarrierOnce(t, BarrierRepoPutBefore, barrierRepoKey(repoId), func() {
				reply := fixture.serve(http.MethodPut, base+trial.win+id, token, nil)
				if reply.Code != http.StatusOK {
					t.Fatalf("the racing placement: %d %s", reply.Code, refusalOf(t, reply).GetCode())
				}
			})
			requireRefusal(t, fixture.serve(http.MethodPut, base+trial.pause+id, token, nil),
				http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
			if repo := fixture.repoObject(repoId); repo.GetState() != trial.wantState ||
				sidecar.EvsRepoOpenArrival(repo) != (trial.win == "") {
				t.Fatalf("the paused writer changed the winning repo: %v", repo)
			}
		})
	}
}
