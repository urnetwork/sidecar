//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// What the page says of a move to the hosted store before the person's yes (storage_upgrade.go's look), and what the move makes of
// a repo that the store here says nothing of (storage_upgrade_repo.go).

package sidecar

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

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

// The store here refuses its own device a repo that its log gives it no right to: another member's own, and one that was made
// with our servers since the log went there. The move goes on. What is in use here stays for its member's own device to bring,
// also where that device has just closed it, and what isn't here is none of this move's.
func TestStorageUpgradeGoesOnPastReposThatTheStoreRefusesIt(t *testing.T) {
	ctx := t.Context()
	world := newStorageMergeHomeWorld(t)
	net := world.home
	theirMemberId, theirs := net.consentedMember("another member")
	// a general folder of theirs this device administers too, as every member does where the network has no policy document
	create := func(label string) Id {
		repoId := testConfigId(label)
		net.mustPost(theirs, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
			Header: net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
		})
		return repoId
	}
	usedId, closedId := create("a vault in use"), create("a vault that its member's device brings")
	unwrittenId, thereId := create("a vault that nobody has written to"), create("a vault made with our servers")

	home := world.atHome()
	mover := home.sidecar
	mover.setAuthority(&storageJoinTestAuthority{testActAuthority: &testActAuthority{}, state: net.log.State()})
	cluster, err := home.service().Backend().BlobStore().FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	for repoId, state := range map[Id]protocol.EvsRepoState{
		usedId: protocol.EvsRepoState_EVS_REPO_ACTIVE, closedId: protocol.EvsRepoState_EVS_REPO_MOVING, unwrittenId: protocol.EvsRepoState_EVS_REPO_KEYING,
	} {
		object := evsTestRepoObject(state, "")
		object.RepoId, object.NetworkId = repoId.Bytes(), net.networkId.Bytes()
		if state == protocol.EvsRepoState_EVS_REPO_MOVING {
			object.MigrationId = NewId().Bytes()
		}
		content, err := MarshalEvsRepoObject(object)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cluster.PutIfNoneMatch(ctx, EvsRepoObjectKey(repoId), content, nil); err != nil {
			t.Fatal(err)
		}
	}
	refuses := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		status, _ := EvsRefusalStatus(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
		evsTestRefuse(writer, &evsTestRefusal{status: status, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE}})
	})
	engine := mover.StorageMigrations()
	if engine == nil {
		t.Fatal("the migration engine did not open")
	}
	migration := testStorageMove(StorageMoveStageFiles)
	migration.Upgrade, migration.Repos = &SidecarMigrationToHosted{LogMoveId: NewId()}, nil
	migration.Source = StorageStoreRef{Mode: StorageModeNetwork, HolderId: &net.owner.sidecarId, GenesisSha256: net.chain0()}
	run := &storageUpgradeRun{
		mover: &storageTeamMover{sidecar: mover}, engine: engine, migration: migration,
		held: &storageUpgradeSource{
			service: home.service(), ref: migration.Source, state: net.log.State(),
			identity: &SidecarIdentity{NetworkId: net.networkId, SidecarId: net.owner.sidecarId, IdentityPublicKey: net.owner.publicKey()},
		},
		source: evsTestPipeClient(t, refuses, evsTestDiskStore(t), nil), destination: evsTestPipeClient(t, http.NotFoundHandler(), evsTestDiskStore(t), nil),
	}
	// a second look finds what the first one wrote down
	for look := range 2 {
		if look == 1 {
			// as this device recorded it while it still administered the repo
			migration.repo(closedId).Closed = &SidecarMigrationClosed{AtMillis: 1}
		}
		if err := run.takeRepos(ctx); err != nil {
			t.Fatalf("look %d: a repo that the store refuses this device ended the move: %v", look+1, err)
		}
		stay := map[Id]bool{}
		for _, repo := range migration.Repos {
			stay[repo.RepoId] = repo.Stays != nil && *repo.Stays == theirMemberId && !repo.Admin
		}
		if len(stay) != 2 || !stay[usedId] || !stay[closedId] {
			t.Errorf("look %d: the move has %v, want what is in use here, the vault %s and the closed one %s, each left to its member. Not here is %s", look+1, stay, usedId, closedId, thereId)
		}
		if closed := migration.closedRepo(); closed != nil {
			t.Fatalf("look %d: the move takes the repo that another member's device closed for one of its own, and tries for ever to bring it: %+v", look+1, closed)
		}
	}
	if err := run.moveFiles(ctx); err != nil || !migration.Upgrade.Closed {
		t.Errorf("with nothing of its own left the move ended with %v, the store here closed to new repos: %t", err, migration.Upgrade.Closed)
	}
}

// The last looks of a move run beside a network that goes on: another device makes a folder with the hosted store, and the
// store here reads that far in the log only a while later, after a restart of this device seconds later. It gives this
// device no right to a folder that its log doesn't know, nor to a teammate's own. Neither is a reason to end the move: the
// first is nothing that this store has, and the second stays here until its member's device brings it (owner decision 1619).
func TestStorageUpgradeLooksPastWhatItsOwnLogGivesNoRightTo(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	net := world.home
	phone := net.device("the person's phone", net.ownerMemberId)
	net.admitDevice(net.owner, phone, 0)
	teammateId, theirs := net.consentedMember("a teammate")
	create := func(device testConfigDevice, label string, kind protocol.RepoKind) Id {
		repoId := testConfigId(label)
		net.mustPost(device, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: repoId.Bytes(), Kind: kind})
		return repoId
	}
	vaultId := create(theirs, "the teammate's vault", protocol.RepoKind_REPO_KIND_VAULT)

	home := world.atHome()
	t.Cleanup(home.sidecar.InstallAuthority(&testEnclaveLogAuthority{testActAuthority: newTestActAuthority(), log: net.log}))
	service := home.service()
	cluster, err := service.Backend().BlobStore().FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	object := evsTestRepoObject(protocol.EvsRepoState_EVS_REPO_ACTIVE, "")
	object.RepoId, object.NetworkId, object.Kind, object.StateMs = vaultId.Bytes(), net.networkId.Bytes(), protocol.RepoKind_REPO_KIND_VAULT, 5
	content, err := MarshalEvsRepoObject(object)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cluster.PutIfNoneMatch(t.Context(), EvsRepoObjectKey(vaultId), content, nil); err != nil {
		t.Fatal(err)
	}

	// the store's evs answers for a repo as its guard does: by the scopes that the store's own log gives the caller
	// (StorageAuthenticator)
	refused, laterId := map[string]int{}, testConfigId("a folder made with our servers")
	source := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		state, err := service.ConfigSequencer().State(request.Context(), net.networkId)
		if err != nil {
			t.Errorf("the store's own log: %v", err)
			writer.WriteHeader(http.StatusInternalServerError)
			return
		}
		acl, err := state.Acl()
		if err != nil {
			t.Error(err)
		}
		scopes, err := StorageExchangeScopes(&AclGateSnapshot{Pin: state.Pin(), Config: state, Acl: acl}, net.owner.sidecarId, AclTokenAudienceEvs, home.sidecar.clock.Now())
		if err != nil {
			t.Errorf("the store gives its own device no scopes: %v", err)
		}
		code := protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND
		repo := strings.TrimPrefix(request.URL.Path, "/evs/v1/repos/")
		if !slices.ContainsFunc([]Id{vaultId, laterId}, func(repoId Id) bool {
			return repo == evsUrlId(repoId) && slices.Contains(scopes, evsRepoScope(repoId, evsScopeRead))
		}) {
			code = protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE
			refused[repo] += 1
		}
		status, _ := EvsRefusalStatus(code)
		body, err := proto.Marshal(&protocol.EvsRefusalReply{Code: code})
		if err != nil {
			t.Error(err)
		}
		writer.Header().Set("Content-Type", evsHttpContentType)
		writer.WriteHeader(status)
		writer.Write(body)
	})
	engine := home.sidecar.StorageMigrations()
	if engine == nil {
		t.Fatal("the migration engine did not open")
	}
	if _, err := engine.List(); err != nil {
		t.Fatal(err)
	}
	migration := testStorageMove(StorageMoveStageCleaning)
	migration.Repos, migration.ByteCount = nil, 0
	migration.Source = StorageStoreRef{Mode: StorageModeNetwork, HolderId: &net.owner.sidecarId, GenesisSha256: net.chain0()}
	migration.Upgrade = &SidecarMigrationToHosted{LogMoveId: NewId(), Closed: true}
	if err := engine.save(migration); err != nil {
		t.Fatal(err)
	}
	run := &storageUpgradeRun{
		mover: &storageTeamMover{sidecar: home.sidecar}, engine: engine, migration: migration,
		held: &storageUpgradeSource{
			service: service, ref: migration.Source, state: net.log.State(),
			identity: &SidecarIdentity{NetworkId: net.networkId, SidecarId: net.owner.sidecarId, IdentityPublicKey: net.owner.publicKey()},
		},
		source: evsTestPipeClient(t, source, evsTestDiskStore(t), nil),
	}

	create(phone, "a folder made with our servers", protocol.RepoKind_REPO_KIND_GENERAL)
	if state, _, err := run.heldRights(t.Context()); err != nil || state.Pin().GetVersion() != net.n-1 {
		t.Fatalf("the store's log is at %d, not one entry behind the network's %d: %v", state.Pin().GetVersion(), net.n, err)
	}
	if err := run.takeRepos(t.Context()); err != nil {
		t.Fatalf("the move ends at its look: %v", err)
	}
	for what, repoId := range map[string]Id{"the folder made with our servers": laterId, "the teammate's vault": vaultId} {
		if refused[evsUrlId(repoId)] == 0 {
			t.Errorf("the store gives its device a right to %s, so this look proves nothing", what)
		}
	}
	if migration.repo(laterId) != nil {
		t.Error("the move takes a folder that was never here")
	}
	if vault := migration.repo(vaultId); vault == nil || vault.Finished() || vault.Stays == nil || *vault.Stays != teammateId {
		t.Errorf("the teammate's vault, in use here until their device brings it, stands as %+v", vault)
	}
	if empty, err := run.homeEmpty(t.Context()); err != nil || empty {
		t.Errorf("the store that holds the teammate's vault may go: %t, %v", empty, err)
	}
}
