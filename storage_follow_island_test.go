//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

import (
	"errors"
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A device that joins while an island's move waits, as for a payment: the hosted store has the log and nothing of the repos,
// and nobody told it of them. The log says that they come from another device, so a call on one, and one on its keys, says
// that the repo still moves. A repo that a third device made since is none of the island's, and once the island is empty the
// hosted store's word on any repo stands.
func TestStorageFollowSaysThatAnIslandsRepoIsStillToComeBeforeItIsPlaced(t *testing.T) {
	world := newStorageFollowTestWorld(t)
	network := newTestConfigNet(t)
	waitingId := world.joinsIsland(t, network)
	other := network.device("other", network.owner.memberId)
	network.admitDevice(network.owner, other, 0)
	network.mustPost(network.owner, bridge.SignedType_SIGNED_INDEXER_SET, network.hostedIndexerSet(network.owner, false))
	lateId := network.createRepo("made on the island since")
	madeId := testConfigId("made elsewhere since")
	network.mustPost(other, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: network.header(), RepoId: madeId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
	})
	world.hosted.gkm = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }
	scopes := []GkmRepoScope{}
	for _, repoId := range []Id{waitingId, lateId, madeId} {
		scopes = append(scopes, GkmRepoScope{RepoId: repoId, Role: GkmScopeRoleWrite})
	}
	world.keys.SetRepoScopes(scopes)
	check := func(when string, repoId Id, moves bool) {
		t.Helper()
		path := "/evs/v1/repos/" + evsUrlId(repoId)
		for _, call := range []struct{ method, path string }{{method: http.MethodGet, path: path + "/refs"}, {method: http.MethodPost, path: path + "/push"}} {
			var offline *EvsHolderOfflineError
			status, _, err := world.call(t, call.method, call.path, "")
			if moves && (!errors.As(err, &offline) || !offline.Moving || !StoreUnanswered(err)) || !moves && (err != nil || status != http.StatusNotFound) {
				t.Fatalf("%s, %s: %d, %v", when, call.method, status, err)
			}
		}
		var offline *EvsHolderOfflineError
		_, err := world.keys.Generations(t.Context(), repoId, repoId, 0)
		if moves && (!errors.As(err, &offline) || !offline.Moving) || !moves && !IsGkmStatus(err, http.StatusForbidden) {
			t.Fatalf("%s, its keys: %v", when, err)
		}
	}
	world.device.authorities.authority = &storageJoinTestAuthority{state: network.log.State()}
	check("on the device that the storage comes from", waitingId, false)

	world.joins(t, network)
	check("a repo that waits", waitingId, true)
	check("a repo that the island got since", lateId, true)
	check("a repo that another device made since", madeId, false)
	if _, followed := world.device.storeFollowed(); followed || len(world.left.took()) != 0 {
		t.Fatalf("a device that joined an island's network follows a store: %t", followed)
	}

	// it came: what isn't in it isn't still to come
	path := "/evs/v1/repos/" + evsUrlId(lateId)
	world.hosted.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED)
	if status, _, err := world.call(t, http.MethodGet, path+"/refs", ""); err != nil || status != http.StatusOK {
		t.Fatalf("a repo that came: %d, %v", status, err)
	}
	world.hosted.set(path+"/objects/none", protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
	for range 2 {
		if status, _, err := world.call(t, http.MethodGet, path+"/objects/none", ""); err != nil || status != http.StatusNotFound {
			t.Fatalf("nothing in a repo that came: %d, %v", status, err)
		}
	}

	network.mustPost(network.owner, bridge.SignedType_SIGNED_INDEXER_SET, network.hostedIndexerSet(network.owner, true))
	world.device.authorities.authority = &storageJoinTestAuthority{state: network.log.State()}
	check("once nothing is left on the island", waitingId, false)
}

// The island keeps a deleted repo until nobody can restore it any more, and no other device can ask it. A restore that evs is
// asked for there says that the repo still moves, and not that there is nothing to restore, until the island is empty.
func TestStorageFollowSaysThatAnIslandsDeletedRepoIsStillToCome(t *testing.T) {
	world := newStorageFollowTestWorld(t)
	network := newTestConfigNet(t)
	repoId := world.joinsIsland(t, network)
	network.mustPost(network.owner, bridge.SignedType_SIGNED_INDEXER_SET, network.hostedIndexerSet(network.owner, false))
	network.mustPost(network.owner, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{
		Header: network.header(), RepoId: repoId.Bytes(), DeletionId: NewId().Bytes(),
	})
	world.joins(t, network)
	path := "/evs/v1/repos/" + evsUrlId(repoId)
	var offline *EvsHolderOfflineError
	if status, _, err := world.call(t, http.MethodPost, path+"/restore", ""); !errors.As(err, &offline) || !offline.Moving {
		t.Errorf("a restore while the island holds the repo: %d, %v", status, err)
	}
	if status, _, err := world.call(t, http.MethodGet, path+"/refs", ""); err != nil || status != http.StatusNotFound {
		t.Errorf("a read of the deleted repo: %d, %v", status, err)
	}

	network.mustPost(network.owner, bridge.SignedType_SIGNED_INDEXER_SET, network.hostedIndexerSet(network.owner, true))
	world.device.authorities.authority = &storageJoinTestAuthority{state: network.log.State()}
	if status, _, err := world.call(t, http.MethodPost, path+"/restore", ""); err != nil || status != http.StatusNotFound {
		t.Errorf("a restore once nothing is left on the island: %d, %v", status, err)
	}
}
