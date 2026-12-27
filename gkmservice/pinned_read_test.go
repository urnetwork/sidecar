package gkmservice

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A repo that holds a group with generation 1 in state, and an admin's token.
func newGkmPinnedReadWorld(t *testing.T, state protocol.EvsRepoState) *gkmMigrateWorld {
	world := newGkmMigrateWorld(t, state)
	fixture := world.fixture
	fixture.fileForm(world.repoId, "meta-2", 1, world.groupId)
	rotate := fixture.marshal(&protocol.GenRotate{RepoId: world.repoId.Bytes(), GroupId: world.groupId.Bytes(), Generation: 1})
	fixture.put("meta-2", GkmGenerationKey(world.groupId, 1), fixture.marshal(&bridge.Signed{
		Body: rotate, SignerId: testId("creator").Bytes(), Signature: make([]byte, 64), Type: uint32(bridge.SignedType_SIGNED_GEN_ROTATE),
	}))
	return world
}

// §10.14's three reads a device judges its pin by, each asked past the newest object that stands.
func (self *gkmMigrateWorld) pinnedReadPaths() []string {
	group := "/gkm/groups/" + sidecar.EvsKeyId(self.groupId)
	return []string{group + "/gen?since=1", group + "/epochs?after=1", "/gkm/repos/" + sidecar.EvsKeyId(self.repoId) + "/drop-key?since=1"}
}

// §10.14's pinned reads (HOME-3, HOME-4, HOME-7, HOME-8): a move's destination while the repo arrives and its source
// once it moved or is shredded answer the plain read with what they hold and the pinned one 503, so an absence there
// is never read as a rollback. A repo held whole answers both alike, one that is moving still its source's. What a
// hidden arrival's plain read answers is not told here.
func TestGkmPinnedReadsAnswerOverARepoHeldWholeAlone(t *testing.T) {
	world := newGkmPinnedReadWorld(t, protocol.EvsRepoState_EVS_REPO_ACTIVE)
	whole := map[protocol.EvsRepoState]bool{
		protocol.EvsRepoState_EVS_REPO_KEYING: true, protocol.EvsRepoState_EVS_REPO_ACTIVE: true,
		protocol.EvsRepoState_EVS_REPO_DELETED: true, protocol.EvsRepoState_EVS_REPO_MOVING: true,
	}
	for number := range protocol.EvsRepoState_name {
		state := protocol.EvsRepoState(number)
		if state == protocol.EvsRepoState_EVS_REPO_STATE_UNSPECIFIED {
			continue
		}
		world.setRepoState(state, testId("move"))
		want := http.StatusServiceUnavailable
		if whole[state] {
			want = http.StatusOK
		}
		hidden := sidecar.EvsRepoMergeArrival(state) || sidecar.EvsRepoWholeArrival(state)
		for _, path := range world.pinnedReadPaths() {
			if status := world.fixture.serve(http.MethodGet, path, world.token, nil).Code; !hidden && status != http.StatusOK {
				t.Errorf("%s in %v: %d", path, state, status)
			}
			if status := world.fixture.serve(http.MethodGet, path+"&pinned=1", world.token, nil).Code; status != want {
				t.Errorf("%s pinned in %v: %d, want %d", path, state, status, want)
			}
		}
	}
	for _, path := range world.pinnedReadPaths() {
		for _, query := range []string{"&pinned=0", "&pinned=", "&pinned=1&pinned=1"} {
			if status := world.fixture.serve(http.MethodGet, path+query, world.token, nil).Code; status != http.StatusBadRequest {
				t.Errorf("%s%s: %d", path, query, status)
			}
		}
	}
}

// A cluster whose next listing under a prefix is followed by act, before its caller sees it.
type gkmActAfterListCluster struct {
	sidecar.BlobCluster

	keyPrefix string
	act       func()
}

func (self *gkmActAfterListCluster) List(ctx context.Context, keyPrefix string, startAfter string, limit int) ([]*sidecar.BlobInfo, bool, error) {
	infos, more, err := self.BlobCluster.List(ctx, keyPrefix, startAfter, limit)
	if act := self.act; act != nil && keyPrefix == self.keyPrefix {
		self.act = nil
		act()
	}
	return infos, more, err
}

// One generations read of world's repo over cluster, past the checks before its handler.
func (self *gkmMigrateWorld) pinnedGenerations(cluster sidecar.BlobCluster) *httptest.ResponseRecorder {
	path := "/gkm/groups/" + sidecar.EvsKeyId(self.groupId) + "/gen?since=0&pinned=1"
	recorder := httptest.NewRecorder()
	request := &GkmRequest{
		engine: self.fixture.engine, Writer: recorder, Ctx: self.fixture.ctx, Cluster: cluster, RepoId: self.repoId, GroupId: &self.groupId,
		authorized: true,
		Http:       httptest.NewRequestWithContext(self.fixture.ctx, http.MethodGet, path, nil),
	}
	self.fixture.engine.serveGenerationsRead(request)
	return recorder
}

// A pinned read across the switch: a source freed while its generations are listed answers 503, and a destination
// that turns active under the listing does too, for the listing may have missed what landed before it did.
func TestGkmPinnedReadRechecksTheRepoAroundItsListing(t *testing.T) {
	for _, move := range []struct{ from, to protocol.EvsRepoState }{
		{from: protocol.EvsRepoState_EVS_REPO_MOVING, to: protocol.EvsRepoState_EVS_REPO_MOVED},
		{from: protocol.EvsRepoState_EVS_REPO_ARRIVING, to: protocol.EvsRepoState_EVS_REPO_ACTIVE},
	} {
		world := newGkmPinnedReadWorld(t, protocol.EvsRepoState_EVS_REPO_ACTIVE)
		world.setRepoState(move.from, testId("move"))
		cluster := &gkmActAfterListCluster{
			BlobCluster: world.fixture.cluster("meta-2"), keyPrefix: GkmGenerationPrefix(world.groupId),
			act: func() { world.setRepoState(move.to, testId("move")) },
		}
		if recorder := world.pinnedGenerations(cluster); recorder.Code != http.StatusServiceUnavailable {
			t.Errorf("from %v to %v under the listing: %d", move.from, move.to, recorder.Code)
		}
	}
	// its twin, over a repo that stays whole, answers the generation
	world := newGkmPinnedReadWorld(t, protocol.EvsRepoState_EVS_REPO_MOVING)
	recorder := world.pinnedGenerations(world.fixture.cluster("meta-2"))
	reply := &protocol.GkmGenerationsReply{}
	if recorder.Code != http.StatusOK || proto.Unmarshal(recorder.Body.Bytes(), reply) != nil || len(reply.GetGenerations()) != 1 {
		t.Errorf("a repo that stays whole: %d with %d generations", recorder.Code, len(reply.GetGenerations()))
	}
}
