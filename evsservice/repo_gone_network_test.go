package evsservice

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"net/http"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Puts an active repo into state as a create, a move or a merge leaves it open, past evs's own rows.
func (self *evsFixture) openRepoIn(repoId sidecar.Id, state protocol.EvsRepoState) *protocol.EvsRepoObject {
	cluster := self.rawCluster("meta-1")
	object, etag, err := sidecar.ReadEvsRepoObject(self.ctx, cluster, repoId)
	if err != nil {
		self.t.Fatal(err)
	}
	object.State = state
	if state != protocol.EvsRepoState_EVS_REPO_KEYING {
		object.MigrationId = testId("migration").Bytes()
	}
	if sidecar.EvsRepoMergeArrival(state) {
		object.MigrationSourceGenesis = bytes.Repeat([]byte{2}, sha256.Size)
	}
	if state == protocol.EvsRepoState_EVS_REPO_WHOLE_SEALED {
		object.MovedGkmFloor = 1
		object.MigrationGroupForms = bytes.Repeat([]byte{4}, sidecar.GkmWholeFormsInventoryByteCount)
	}
	objectBytes, err := sidecar.MarshalEvsRepoObject(object)
	if err != nil {
		self.t.Fatal(err)
	}
	if _, err := cluster.PutIfMatch(self.ctx, RepoKey(repoId), etag, objectBytes, nil); err != nil {
		self.t.Fatal(err)
	}
	// past the cache's bound, so every row reads the object as it is now
	self.clock.Advance(time.Minute)
	return object
}

// The step that ends a repo of a gone network is not evs's: for a network that exists a delete with now of a repo a
// create, a move or a merge left open is refused, and a write of that very step through evs's one path for transitions
// is refused too, repo/ and the repo's objects left as they were. Written past evs, as the deletion of the network's
// storage writes it, evs.shred ends the repo as any other: its families gone and the tombstone under that deletion.
func TestRepoOfAnExistingNetworkIsRefusedAGoneNetworksEnd(t *testing.T) {
	for _, state := range []protocol.EvsRepoState{
		protocol.EvsRepoState_EVS_REPO_KEYING, protocol.EvsRepoState_EVS_REPO_ARRIVING, protocol.EvsRepoState_EVS_REPO_MOVING,
		protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING, protocol.EvsRepoState_EVS_REPO_MERGE_SEALED,
		protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING, protocol.EvsRepoState_EVS_REPO_WHOLE_SEALED,
	} {
		t.Run(state.String(), func(t *testing.T) {
			fixture := newEvsFixture(t)
			repoId, admin := testId("repo"), testId("sidecar-a")
			fixture.activeRepo(repoId, admin)
			fixture.plantRepoObjects(repoId)
			held := fixture.openRepoIn(repoId, state)
			networkId := sidecar.Id(held.GetNetworkId())
			families := len(fixture.repoFamilies(repoId))
			unchanged := func(what string) {
				t.Helper()
				if object := fixture.repoObject(repoId); !proto.Equal(object, held) {
					t.Fatalf("%s left %v", what, object)
				}
				if left := len(fixture.repoFamilies(repoId)); left != families || families == 0 {
					t.Fatalf("%s left %d of %d families", what, left, families)
				}
			}

			fixture.projectDeletion(repoId, &EvsRepoDeletionFacts{DeletionId: testId("deletion"), Now: true, Time: fixture.clock.Now(), SignerSidecarId: admin})
			if status := fixture.lifecycle(http.MethodDelete, repoId, "?now=1", admin); status != http.StatusConflict {
				t.Fatalf("a delete with now: %d", status)
			}
			unchanged("a delete with now")

			cluster := fixture.rawCluster("meta-1")
			goneStep := func(read *EvsRepoRead) (*protocol.EvsRepoObject, error) {
				return sidecar.EvsRepoShreddingOfGoneNetwork(read.Object, networkId, fixture.clock.Now())
			}
			if _, err := transitionRepo(fixture.ctx, cluster, NewRepoCache(fixture.clock, DefaultEvsSettings()), repoId, 0, raiseTestClassify, goneStep); !errors.Is(err, sidecar.ErrEvsRepoTransition) {
				t.Fatalf("the step through evs: %v", err)
			}
			unchanged("the step through evs")

			// the network is gone: its storage's deletion writes the step itself
			object, etag, err := sidecar.ReadEvsRepoObject(fixture.ctx, cluster, repoId)
			if err != nil {
				t.Fatal(err)
			}
			next, err := goneStep(&EvsRepoRead{Object: object})
			if err != nil {
				t.Fatal(err)
			}
			nextBytes, err := sidecar.MarshalEvsRepoObject(next)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := cluster.PutIfMatch(fixture.ctx, RepoKey(repoId), etag, nextBytes, nil); err != nil {
				t.Fatal(err)
			}
			deletionId := sidecar.EvsGoneNetworkDeletionId(networkId)
			probe := &shredProbe{}
			fixture.clock.Advance(evsShredSettleWait)
			if outcome, err := RunShred(fixture.ctx, fixture.host.ServiceHost(), probe.deps(nil), EvsShredArgs(repoId, deletionId, false)); err != nil || outcome != EvsShredFirstPassDone {
				t.Fatalf("first pass: %v %v", outcome, err)
			}
			fixture.clock.Advance(evsShredStragglerWait)
			if outcome, err := RunShred(fixture.ctx, fixture.host.ServiceHost(), probe.deps(nil), EvsShredArgs(repoId, deletionId, true)); err != nil || outcome != EvsShredShredded {
				t.Fatalf("final pass: %v %v", outcome, err)
			}
			if left := fixture.repoFamilies(repoId); len(left) != 0 {
				t.Errorf("left: %v", left)
			}
			if object := fixture.repoObject(repoId); object.GetState() != protocol.EvsRepoState_EVS_REPO_SHREDDED || sidecar.Id(object.GetDeletionId()) != deletionId {
				t.Errorf("tombstone %v", object)
			}
		})
	}
}
