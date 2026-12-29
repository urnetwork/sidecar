//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// What the page says of a move to the hosted store before the person's yes (storage_upgrade.go's look).

package sidecar

import (
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What another of the person's devices made counts in what would move, by what this device's own disk holds of it: the
// yes that makes this device an admin of it comes after the page has said how much moves and what it costs (DESIGN-UI
// ST13). A folder that another member's own device brings, one that is deleted and one that nobody has written to count
// nothing.
func TestStorageUpgradeCountsWhatAnotherDeviceMade(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	net := world.home
	phone := net.device("the person's phone", net.ownerMemberId)
	net.admitDevice(net.owner, phone, 0)
	_, theirs := net.consentedMember("another member")
	create := func(device testConfigDevice, label string) Id {
		repoId := testConfigId(label)
		net.mustPost(device, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
			Header: net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
		})
		return repoId
	}
	photosId, againId, deletedId := create(phone, "the phone's photos"), create(phone, "a folder that moved before"), create(phone, "a deleted folder")
	unwrittenId, theirsId := create(phone, "a folder that nobody has written to"), create(theirs, "the other member's folder")

	home := world.atHome()
	leg := home.sidecar.leg.(*sidecarConnectLeg)
	leg.components = append(leg.components, &EvsComponent{client: evsTestPipeClient(t, http.NotFoundHandler(), evsTestDiskStore(t), nil)})
	cluster, err := home.service().Backend().BlobStore().FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	segments, err := home.service().Backend().BlobStore().SegmentCluster()
	if err != nil {
		t.Fatal(err)
	}
	put := func(cluster BlobCluster, key string, body []byte) {
		t.Helper()
		if _, err := cluster.PutIfNoneMatch(t.Context(), key, body, nil); err != nil {
			t.Fatal(err)
		}
	}
	const segmentByteCount, slotByteCount, mapByteCount = 5000, 300, 20
	for repoId, state := range map[Id]protocol.EvsRepoState{
		photosId: protocol.EvsRepoState_EVS_REPO_ACTIVE, againId: protocol.EvsRepoState_EVS_REPO_ACTIVE,
		deletedId: protocol.EvsRepoState_EVS_REPO_DELETED, theirsId: protocol.EvsRepoState_EVS_REPO_ACTIVE,
	} {
		deletion := ""
		if repoId == deletedId {
			deletion = "the deletion"
		}
		object := evsTestRepoObject(state, deletion)
		object.RepoId, object.NetworkId, object.StateMs = repoId.Bytes(), net.networkId.Bytes(), 5
		content, err := MarshalEvsRepoObject(object)
		if err != nil {
			t.Fatal(err)
		}
		put(cluster, EvsRepoObjectKey(repoId), content)
		put(segments, "seg/"+EvsKeyId(repoId)+"/one", make([]byte, segmentByteCount))
		put(segments, "seg/"+EvsKeyId(repoId)+"/two", make([]byte, segmentByteCount))
		put(cluster, "slot/"+EvsKeyId(repoId)+"/one", make([]byte, slotByteCount))
		put(cluster, "pmap/"+EvsKeyId(repoId)+"/ref/1/map/0/_", make([]byte, mapByteCount))
	}
	put(cluster, "reseed/"+EvsKeyId(againId)+"/ref", make([]byte, 1))

	identity := &SidecarIdentity{NetworkId: net.networkId, SidecarId: net.owner.sidecarId, IdentityPublicKey: net.owner.publicKey()}
	source := &storageUpgradeSource{service: home.service(), ref: StorageStoreRef{Mode: StorageModeNetwork, HolderId: &net.owner.sidecarId}, state: net.log.State(), identity: identity}
	mover, look := &storageTeamMover{sidecar: home.sidecar}, &StorageTeamLook{}
	largest, err := mover.count(t.Context(), source, look, home.sidecar.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	const folderByteCount = 2*segmentByteCount + slotByteCount + mapByteCount
	want := map[Id]int64{photosId: folderByteCount, againId: folderByteCount + 1, deletedId: 0, unwrittenId: 0, theirsId: 0}
	for _, repo := range look.Repos {
		byteCount, known := want[repo.RepoId]
		if !known || repo.ByteCount != byteCount || repo.Admin || repo.JoinsAdmins() != (repo.RepoId != theirsId) || repo.WholeArrival != (repo.RepoId == againId) {
			t.Errorf("the look has %+v, want %d bytes", repo, byteCount)
		}
		delete(want, repo.RepoId)
	}
	if len(want) != 0 {
		t.Errorf("the look leaves out %v", want)
	}
	if look.ByteCount != 2*folderByteCount+1 || largest != folderByteCount+1 {
		t.Errorf("the page says that %d bytes move, the largest folder %d, and this device holds %d of the person's", look.ByteCount, largest, 2*folderByteCount+1)
	}
}
