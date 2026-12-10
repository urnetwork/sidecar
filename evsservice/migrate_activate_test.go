package evsservice

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

type mergeArrivalFixture struct {
	*migrateFixture
	genesis [sha256.Size]byte
	token   string
}

func newMergeArrivalFixture(t *testing.T) *mergeArrivalFixture {
	fixture := newMigrateFixture(t)
	check := fixture.check
	world := &mergeArrivalFixture{
		migrateFixture: fixture,
		genesis:        sha256.Sum256([]byte("other signed Genesis")),
		token:          fixture.pushFixture.token(fixture.adminId, "admin"),
	}
	fixture.putRepoObject(&protocol.EvsRepoObject{
		State: protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING, MigrationId: fixture.migrationId.Bytes(),
		MigrationSourceGenesis: world.genesis[:],
	})
	fixture.appendState(check.signingKey, []sidecar.Id{check.signerId, check.otherId}, check.otherId)
	form, err := proto.Marshal(&protocol.GroupForm{RepoId: check.repoId.Bytes(), GroupId: check.groupId.Bytes()})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := proto.Marshal(&bridge.Signed{Type: uint32(bridge.SignedType_SIGNED_GROUP_FORM), Body: form})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.cluster.PutIfNoneMatch(fixture.ctx, evsGkmFormPrefix(check.repoId)+keyNumber(1), signed, nil); err != nil {
		t.Fatal(err)
	}
	return world
}

func (self *mergeArrivalFixture) sourceOnlyPush(refId sidecar.Id, baseVersion uint64, baseChain [sha256.Size]byte) *protocol.EvsMigrateRequest {
	plan := self.kept()
	plan.RefId = refId
	plan.BaseVersion, plan.BaseChain = baseVersion, baseChain
	plan.Auth = &bridge.AuthPin{Version: 123, Chain: bytes.Repeat([]byte{7}, sha256.Size)}
	plan.SignerSidecarId = testId("device only the source log admits")
	self.create(plan, fmt.Sprintf("path-%d", baseVersion))
	body := self.signedBody(plan, self.check.signingKey, plan.SignerSidecarId)
	return &protocol.EvsMigrateRequest{Statement: body.GetStatement(), Payload: body.GetPayload()}
}

func (self *mergeArrivalFixture) take(body *protocol.EvsMigrateRequest) *httptest.ResponseRecorder {
	return self.call(self.token, http.MethodPost, "/migrate?migration="+sidecar.EvsKeyId(self.migrationId), body)
}

func (self *mergeArrivalFixture) activate() *httptest.ResponseRecorder {
	return self.call(self.token, http.MethodPost, "/activate", nil)
}

func (self *mergeArrivalFixture) fileBoundary(sourceGenesis []byte) []byte {
	self.t.Helper()
	head := self.head()
	signed, err := sidecar.SignEvsMoved(sidecar.EvsMovedSign(checkTestSign(self.check.otherKey, self.adminId)), &sidecar.EvsMovedArgs{
		RepoId: self.check.repoId, RefId: self.check.refId, Version: head.Version(), Chain: [sha256.Size]byte(head.Head.GetChain()),
		MigrationId: self.migrationId, SourceGenesisSha256: sourceGenesis, Auth: self.check.auth.Pin(),
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return signed
}

func TestMigrateMergeTakesSourceOnlyHistoryAndRequiresItsBoundary(t *testing.T) {
	world := newMergeArrivalFixture(t)
	body := world.sourceOnlyPush(world.check.refId, 0, sidecar.EvsChainStart(world.check.repoId, world.check.refId))
	requireRefusal(t, world.call(world.token, http.MethodPost, "/migrate", body), http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	world.requireCommitted(world.take(body), 1)
	if head := world.head(); head.Head.GetAuth() != nil {
		t.Fatal("the destination inherited the source's authorization fence")
	}
	requireRefusal(t, world.call(world.token, http.MethodGet, "/refs", nil), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING)
	requireRefusal(t, world.activate(), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING)
	if state := world.repoObject().GetState(); state != protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING {
		t.Fatalf("incomplete activation stopped replay from %s", state)
	}
	wrongGenesis := sha256.Sum256([]byte("another source"))
	requireRefusal(t, world.take(&protocol.EvsMigrateRequest{Moved: world.fileBoundary(wrongGenesis[:])}), http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	boundary := world.fileBoundary(world.genesis[:])
	world.requireCommitted(world.take(&protocol.EvsMigrateRequest{Moved: boundary}), 1)
	world.appendState(world.check.signingKey, []sidecar.Id{world.check.signerId, world.check.otherId}, world.adminId)
	world.requireCommitted(world.take(&protocol.EvsMigrateRequest{Moved: world.fileBoundary(world.genesis[:])}), 1)
	for range 2 {
		if recorder := world.activate(); recorder.Code != http.StatusOK {
			t.Fatalf("activate: %d %s", recorder.Code, refusalOf(t, recorder).GetCode())
		}
	}
	repo := world.repoObject()
	if repo.GetState() != protocol.EvsRepoState_EVS_REPO_ACTIVE || len(repo.GetMigrationSourceGenesis()) != 0 {
		t.Fatalf("activation left %v", repo)
	}
	read := world.read(world.token, &protocol.EvsReadRequest{RefId: world.check.refId.Bytes(), Fresh: true})
	if len(read.objects) != 1 || !bytes.Equal(read.objects[0].GetBody(), boundary) {
		t.Fatal("the active ref did not serve the signed boundary")
	}
	world.clock.Advance(2 * world.settings.PushFenceMargin)
	next := world.plan()
	world.create(next, "another")
	world.requireCommitted(world.push(next), 2)
}

func TestMigrateMergeRefreshesPrunedWitnessWhileHidden(t *testing.T) {
	world := newMergeArrivalFixture(t)
	repoId, refId := world.check.repoId, world.check.refId
	world.requireCommitted(world.take(world.sourceOnlyPush(refId, 0, sidecar.EvsChainStart(repoId, refId))), 1)
	original := world.fileBoundary(world.genesis[:])
	world.requireCommitted(world.take(&protocol.EvsMigrateRequest{Moved: original}), 1)
	current := world.appendState(world.check.signingKey, []sidecar.Id{world.check.signerId, world.check.otherId}, world.adminId)
	world.check.authLog.Retain(current.Pin().GetVersion())
	requireRefusal(t, world.activate(), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE)
	requireRefusal(t, world.take(&protocol.EvsMigrateRequest{Moved: original}), http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	replacement := world.fileBoundary(world.genesis[:])
	world.requireCommitted(world.take(&protocol.EvsMigrateRequest{Moved: replacement}), 1)
	if recorder := world.activate(); recorder.Code != http.StatusOK {
		t.Fatalf("activate: %d %s", recorder.Code, refusalOf(t, recorder).GetCode())
	}
	world.appendState(world.check.signingKey, []sidecar.Id{world.check.signerId, world.check.otherId}, world.adminId)
	requireRefusal(t, world.take(&protocol.EvsMigrateRequest{Moved: world.fileBoundary(world.genesis[:])}),
		http.StatusNotFound, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
	read := world.read(world.token, &protocol.EvsReadRequest{RefId: refId.Bytes(), Fresh: true})
	if len(read.objects) != 1 || !bytes.Equal(read.objects[0].GetBody(), replacement) {
		t.Fatal("the active ref did not serve the refreshed witness")
	}
}

func TestMigrateMergePlacementBindsTheSourceGenesis(t *testing.T) {
	fixture := newEvsFixture(t)
	repoId, admin := testId("cross-log repo"), testId("cross-log admin")
	fixture.projectRepo(repoId, admin)
	migrationId := testId("cross-log move")
	path := "/evs/v1/repos/" + sidecar.EvsKeyId(repoId) + "?migration=merge-" + sidecar.EvsKeyId(migrationId)
	token := fixture.token(admin, repoScope(repoId, "admin"))
	requireRefusal(t, fixture.serve(http.MethodPut, path, token, nil), http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	genesis := sha256.Sum256([]byte("cross-log source"))
	for range 2 {
		if recorder := fixture.serve(http.MethodPut, path+"&source_genesis="+hex.EncodeToString(genesis[:]), token, nil); recorder.Code != http.StatusOK {
			t.Fatalf("place: %d %s", recorder.Code, refusalOf(t, recorder).GetCode())
		}
	}
	obj := fixture.repoObject(repoId)
	if obj.GetState() != protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING || !bytes.Equal(obj.GetMigrationSourceGenesis(), genesis[:]) {
		t.Fatalf("placed %v", obj)
	}
	genesis[0] += 1
	requireRefusal(t, fixture.serve(http.MethodPut, path+"&source_genesis="+hex.EncodeToString(genesis[:]), token, nil),
		http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
	requireRefusal(t, fixture.serve(http.MethodGet, "/evs/v1/repos/"+sidecar.EvsKeyId(repoId), token, nil),
		http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING)
}
