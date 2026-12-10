package evsservice

import (
	"bytes"
	"errors"
	"net/http"
	"strconv"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestMigratePriorWitnessKeepsTheSignedPrefixAndVerifiesItsTail(t *testing.T) {
	world := newMergeArrivalFixture(t)
	repoId, refId := world.check.repoId, world.check.refId
	start := sidecar.EvsChainStart(repoId, refId)
	first := world.sourceOnlyPush(refId, 0, start)
	statement, err := sidecar.ParseEvsStatement(first.GetStatement())
	if err != nil {
		t.Fatal(err)
	}
	prior := world.migrationId
	cut := sidecar.EvsChainNext(start, sidecar.Id(statement.Push.GetPushId()), statement.Sha256)
	pin := world.check.auth.Pin()
	sign := func(at *bridge.AuthPin) []byte {
		t.Helper()
		signed, err := sidecar.SignEvsMoved(sidecar.EvsMovedSign(checkTestSign(world.check.otherKey, world.adminId)), &sidecar.EvsMovedArgs{
			RepoId: repoId, RefId: refId, Version: 1, Chain: cut,
			MigrationId: prior, SourceGenesisSha256: world.genesis[:], Auth: at,
		})
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	original := sign(pin)
	otherLog := proto.Clone(pin).(*bridge.AuthPin)
	otherLog.Chain[0] ^= 1
	offLine := sign(otherLog)

	// A newer verified admin drives this whole move. The first merge's original signer is no longer an admin.
	world.appendState(world.check.signingKey, []sidecar.Id{world.check.signerId}, world.check.signerId)
	world.auth.grant(world.check.signerId, repoId, sidecar.AclEvsAdmin)
	world.token = world.pushFixture.token(world.check.signerId, "admin")
	world.migrationId = testId("same-lineage move")
	world.putRepoObject(&protocol.EvsRepoObject{
		State: protocol.EvsRepoState_EVS_REPO_ARRIVING, MigrationId: world.migrationId.Bytes(),
	})
	path := "/migrate?migration=" + sidecar.EvsKeyId(world.migrationId)
	witness := func(raw []byte) *protocol.EvsMigrateRequest {
		return &protocol.EvsMigrateRequest{Moved: raw}
	}
	stage := path + "&prior_witness=stage"
	requireRefusal(t, world.call(world.token, http.MethodPost, stage, witness(offLine)), http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	requireRefusal(t, world.call(world.token, http.MethodPost, path+"&prior_version=1", first), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING)
	world.requireCommitted(world.call(world.token, http.MethodPost, stage, witness(original)), 1)
	requireRefusal(t, world.activate(), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE)
	if _, err := world.cluster.Head(world.ctx, ReseedKey(repoId, refId)); !errors.Is(err, sidecar.ErrBlobNotFound) {
		t.Fatalf("an unverified prior marker was visible at reseed/: %v", err)
	}
	world.requireCommitted(world.call(world.token, http.MethodPost, path+"&prior_version=1", first), 1)
	if world.head().Head.GetAuth() != nil {
		t.Fatal("the arriving ref inherited the older source's authorization pin")
	}

	unjudgedTail := world.sourceOnlyPush(refId, 1, cut)
	if result := world.call(world.token, http.MethodPost, path+"&prior_version=2", unjudgedTail); result.Code == http.StatusOK {
		t.Fatal("a source-only signer was accepted past the prior witness")
	}
	if world.head().Version() != 1 {
		t.Fatal("the refused source-only tail advanced the head")
	}
	sourceGroup := world.check.groupId
	world.check.groupId = world.groupId
	commitment := world.putGenerationTwo(sidecar.GkmCauseRemove)
	tail := world.planAtTwo(commitment)
	world.create(tail, "same log tail")
	body := world.reseedBody(tail)
	world.check.groupId = sourceGroup
	world.requireCommitted(world.call(world.token, http.MethodPost, path+"&prior_version=2",
		&protocol.EvsMigrateRequest{Statement: body.GetStatement(), Payload: body.GetPayload()}), 2)
	world.requireCommitted(world.call(world.token, http.MethodPost, path+"&prior_witness=verify", witness(original)), 1)
	if recorder := world.activate(); recorder.Code != http.StatusOK {
		t.Fatalf("activate a continued repo: %d %s", recorder.Code, refusalOf(t, recorder).GetCode())
	}
	if state := world.repoObject(); state.GetState() != protocol.EvsRepoState_EVS_REPO_ACTIVE || state.GetMovedGkmFloor() != 1 {
		t.Fatalf("the prior verified group floor was not carried: %v", state)
	}
	reply := world.read(world.token, &protocol.EvsReadRequest{RefId: refId.Bytes(), Fresh: true})
	if reply.head.GetVersion() != 2 || len(reply.objects) != 1 || !bytes.Equal(reply.objects[0].GetBody(), original) {
		t.Fatal("the continued ref did not serve its unchanged former witness")
	}
}

func TestMigratePriorWitnessKeepsTheLegacyRecoveryMarker(t *testing.T) {
	fixture := newMigrateFixture(t)
	fixture.arriving()
	check := fixture.check
	fixture.appendState(check.signingKey, []sidecar.Id{check.signerId, check.otherId}, check.otherId)
	var raw []byte
	for version := 1; version <= 2; version++ {
		plan := fixture.kept()
		fixture.create(plan, "path-"+strconv.Itoa(version))
		fixture.requireCommitted(fixture.migrate(fixture.reseedBody(plan)), uint64(version))
		if version == 1 {
			chain := [32]byte(fixture.head().Head.GetChain())
			var err error
			raw, err = sidecar.SignEvsReseed(checkTestSign(check.otherKey, check.otherId), check.repoId, check.refId, 1, chain, []byte("earlier recovery"))
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	marker := &protocol.EvsMigrateRequest{Statement: raw}
	token := fixture.token(fixture.adminId, "admin")
	path := "/migrate?migration=" + sidecar.EvsKeyId(fixture.migrationId) + "&prior_witness="
	fixture.requireCommitted(fixture.call(token, http.MethodPost, path+"stage", marker), 1)
	fixture.requireCommitted(fixture.call(token, http.MethodPost, path+"verify", marker), 1)
	if held := fixture.engine.readReseedStatement(fixture.ctx, fixture.cluster, check.repoId, check.refId); !bytes.Equal(held, raw) {
		t.Fatal("the recovery marker's signed bytes changed")
	}
}
