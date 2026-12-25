package evsservice

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The route names the repos that are in the store, in any state after their activation, and leaves out every other:
// one that is being made, one that arrives, one that moved away, and one that isn't the network's.
func TestActiveReposNamesWhatIsHere(t *testing.T) {
	fixture := newEvsFixture(t)
	admin := testId("sidecar-a")
	active, deleted, keying, arriving, moved := testId("repo-1"), testId("repo-2"), testId("repo-3"), testId("repo-4"), testId("repo-5")
	unplaced, foreign := testId("repo-6"), testId("repo-7")
	for _, repoId := range []sidecar.Id{active, deleted, moved} {
		fixture.activeRepo(repoId, admin)
	}
	fixture.projectDeletion(deleted, &EvsRepoDeletionFacts{DeletionId: testId("deletion"), Time: fixture.clock.Now(), SignerSidecarId: admin})
	if status := fixture.lifecycle(http.MethodDelete, deleted, "", admin); status != http.StatusOK {
		t.Fatalf("delete: %d", status)
	}
	fixture.moveOut(moved, admin, testId("migration"), protocol.EvsStoreMode_EVS_STORE_ISLAND)
	fixture.projectRepo(keying, admin)
	if status := fixture.putRepo(keying, admin); status != http.StatusOK {
		t.Fatalf("create: %d", status)
	}
	fixture.projectRepo(arriving, admin)
	if recorder := fixture.serve(http.MethodPut, "/evs/v1/repos/"+sidecar.EvsKeyId(arriving)+"?migration="+sidecar.EvsKeyId(testId("migration")),
		fixture.token(admin, repoScope(arriving, "admin")), nil); recorder.Code != http.StatusOK {
		t.Fatalf("arrive: %d", recorder.Code)
	}
	fixture.projectRepo(unplaced, admin)
	fixture.clock.Advance(time.Minute)

	// a device that only reads one of them may ask about all of its network's
	token := fixture.token(testId("sidecar-b"), repoScope(active, "r"))
	ask := func(repoIds ...sidecar.Id) []byte {
		request := &protocol.EvsActiveReposRequest{}
		for _, repoId := range repoIds {
			request.RepoIds = append(request.RepoIds, repoId.Bytes())
		}
		return mustMarshal(t, request)
	}
	const path = "/evs/v1/active-repos"
	recorder := fixture.serve(http.MethodPost, path, token, ask(moved, deleted, keying, arriving, unplaced, foreign, active))
	reply := &protocol.EvsActiveReposReply{}
	if err := proto.Unmarshal(recorder.Body.Bytes(), reply); recorder.Code != http.StatusOK || err != nil {
		t.Fatalf("%d: %v", recorder.Code, err)
	}
	if want := [][]byte{deleted.Bytes(), active.Bytes()}; !slices.EqualFunc(reply.GetRepoIds(), want, slices.Equal) {
		t.Fatalf("%x, want %x", reply.GetRepoIds(), want)
	}

	requireRefusal(t, fixture.serve(http.MethodPost, path, token, ask()), http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	requireRefusal(t, fixture.serve(http.MethodPost, path, token, ask(make([]sidecar.Id, sidecar.EvsActiveReposMaxCount+1)...)),
		http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	// what the store can't tell is no answer, and never a repo left out
	fixture.auth.stateLock.Lock()
	fixture.auth.unloaded = true
	fixture.auth.stateLock.Unlock()
	requireRefusal(t, fixture.serve(http.MethodPost, path, token, ask(active)), http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
}
