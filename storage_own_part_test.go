//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

package sidecar

// Whose folders a move of the network's storage leaves where they are, and which of them a device brings by itself later
// (storage_stays.go, storage_own_part.go, storage_upgrade_people.go). Synthetic values only.

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A network of two people: the Owner's holder and next device, and another member's device, each with a vault, and a
// folder that each of the two people made.
type storageStaysTestNet struct {
	*storageAcrossTestNet
	member                          testConfigDevice
	memberId                        Id
	ownVaultId, vaultId             Id
	ownFolderId, folderId, sharedId Id
}

func newStorageStaysTestNet(t *testing.T) *storageStaysTestNet {
	t.Helper()
	across := newStorageAcrossTestNet(t)
	net := across.net
	net.teamPolicy()
	for _, device := range []testConfigDevice{across.holder, across.next} {
		net.mustPost(net.owner, bridge.SignedType_SIGNED_OWNER_CONFIRM, net.ownerConfirm(device))
	}
	stays := &storageStaysTestNet{storageAcrossTestNet: across}
	stays.memberId, stays.member = net.consentedMember("another member")
	make := func(device testConfigDevice, kind protocol.RepoKind) Id {
		repoId := NewId()
		net.mustPost(device, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: repoId.Bytes(), Kind: kind})
		return repoId
	}
	stays.ownVaultId = make(across.holder, protocol.RepoKind_REPO_KIND_VAULT)
	stays.vaultId = make(stays.member, protocol.RepoKind_REPO_KIND_VAULT)
	stays.ownFolderId = make(across.holder, protocol.RepoKind_REPO_KIND_GENERAL)
	stays.folderId = make(stays.member, protocol.RepoKind_REPO_KIND_GENERAL)
	stays.sharedId = make(stays.member, protocol.RepoKind_REPO_KIND_GENERAL)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_ADMIN, stays.adds(stays.sharedId, across.holder))
	return stays
}

// Has the net's head hold the document that a Team starts with, as its Owner's device saves it before anybody else joins
// (SaveAclTeamStart). With no document every member's device administers every folder, whoever made it
// (acl_implicit.hujson), and none is another member's to keep.
func (self *testConfigNet) teamPolicy() {
	self.t.Helper()
	plan, err := PlanAclSave(self.t.Context(), &AclSaveInput{
		Policy: AclTeamStartDocument(), Head: testConfigHead(self.t, self), State: self.log.State(), Now: time.UnixMilli(self.timeMs),
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.writerFold(self.owner, plan.Head, self.n)
}

func (self *storageStaysTestNet) adds(repoId Id, device testConfigDevice) *protocol.RepoAdmin {
	return &protocol.RepoAdmin{
		Header: self.net.header(), RepoId: repoId.Bytes(), SidecarId: device.sidecarId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD,
	}
}

func testStorageRepo(t *testing.T, repos []*SidecarMigrationRepo, repoId Id) *SidecarMigrationRepo {
	t.Helper()
	index := slices.IndexFunc(repos, func(repo *SidecarMigrationRepo) bool { return repo.RepoId == repoId })
	if index < 0 {
		t.Fatalf("no repo %s in %d", repoId, len(repos))
	}
	return repos[index]
}

// The device that takes the storage gets no right to what another member keeps, whichever way it goes: a vault that the log
// refuses it, and a folder that the log would let an Owner's device take. What the person's own other device made is theirs
// to answer for.
func TestAMoveLeavesToEachMemberWhatIsTheirs(t *testing.T) {
	stays := newStorageStaysTestNet(t)
	state, now := stays.net.log.State(), time.UnixMilli(stays.net.timeMs)
	home, err := storageMigrationWholeReposFrom(state, stays.next.sidecarId, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, repoId := range []Id{stays.vaultId, stays.folderId} {
		if repo := testStorageRepo(t, home, repoId); repo.Admin || repo.Own || repo.Stays == nil || *repo.Stays != stays.memberId {
			t.Fatalf("another member's folder on the way home: %+v", repo)
		}
	}
	for _, repoId := range []Id{stays.ownVaultId, stays.ownFolderId, stays.sharedId} {
		if repo := testStorageRepo(t, home, repoId); repo.Stays != nil || !repo.Joins {
			t.Fatalf("the person's own folder on the way home: %+v", repo)
		}
	}
	up, err := storageMigrationReposFrom(state, stays.next.sidecarId, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := storageUpgradeRights(state, stays.next.sidecarId, up, now); err != nil {
		t.Fatal(err)
	}
	for _, repoId := range []Id{stays.vaultId, stays.folderId} {
		if repo := testStorageRepo(t, up, repoId); repo.JoinsAdmins() || repo.Stays == nil || *repo.Stays != stays.memberId {
			t.Fatalf("another member's folder on the way up: %+v", repo)
		}
	}
	for _, repoId := range []Id{stays.ownVaultId, stays.ownFolderId, stays.sharedId} {
		if repo := testStorageRepo(t, up, repoId); !repo.JoinsAdmins() || repo.Stays != nil {
			t.Fatalf("the person's own folder on the way up: %+v", repo)
		}
	}
}

// A folder whose only device is parked or removed is still its member's: no device of an Owner joins its admins in a move,
// which says that nobody's device can move it. What the person's own lost device made stays theirs to answer for, unless
// another member had a part in it, and a folder that only a machine administers is nobody's to take without a word.
func TestAMoveTakesNoFolderWhoseDeviceIsGone(t *testing.T) {
	stays := newStorageStaysTestNet(t)
	instance, _, _ := enrolledInstance(t)
	running := newTestStorageSidecar(t, instance, stays.next.sidecarId)
	now := time.UnixMilli(stays.net.timeMs)
	check := func(label string, state *ConfigState, repoId Id, memberId Id) {
		t.Helper()
		home, err := storageMigrationWholeReposFrom(state, stays.next.sidecarId, now)
		if err != nil {
			t.Fatal(err)
		}
		up, err := storageMigrationReposFrom(state, stays.next.sidecarId, now)
		if err != nil {
			t.Fatal(err)
		}
		if err := storageUpgradeRights(state, stays.next.sidecarId, up, now); err != nil {
			t.Fatal(err)
		}
		for _, repos := range [][]*SidecarMigrationRepo{home, up} {
			if repo := testStorageRepo(t, repos, repoId); repo.JoinsAdmins() || repo.Stays == nil || *repo.Stays != memberId {
				t.Fatalf("%s: %+v", label, repo)
			}
			if said := running.storageStays(state, repos); !slices.ContainsFunc(said, func(member *StorageStaysMember) bool {
				return member.MemberId == memberId && member.NoDevice && !member.Device
			}) {
				t.Fatalf("%s isn't said: %+v", label, said)
			}
		}
	}
	// a state of its own for each, whose row of the device says what became of it
	with := func(sidecarId Id, change func(row *bridge.SidecarRow)) *ConfigState {
		t.Helper()
		state := stays.net.log.State()
		next := newConfigStateBuilder(state, state.n, state.chain, state.timeMs)
		change(next.sidecarForWrite(sidecarId))
		return next.finish()
	}
	check("parked", with(stays.member.sidecarId, func(row *bridge.SidecarRow) { row.ParkedAt = 1 }), stays.folderId, stays.memberId)
	stays.net.revokeLost(stays.net.owner, stays.member.sidecarId)
	state := stays.net.log.State()
	check("removed", state, stays.folderId, stays.memberId)

	stands := func(admins ...Id) *protocol.AclRepo {
		row := &protocol.AclRepo{Kind: protocol.RepoKind_REPO_KIND_GENERAL}
		for _, adminId := range admins {
			row.Admins = append(row.Admins, &protocol.AclRepoAdminRow{SidecarId: adminId.Bytes()})
		}
		return row
	}
	lost := with(stays.holder.sidecarId, func(row *bridge.SidecarRow) { row.RevokedAt = 1 })
	if memberId := storageRepoStays(lost, stands(stays.holder.sidecarId), stays.next.sidecarId); memberId != nil {
		t.Fatalf("what the person's own lost device made stays: %s", *memberId)
	}
	if memberId := storageRepoStays(lost, stands(stays.member.sidecarId, stays.holder.sidecarId), stays.next.sidecarId); memberId == nil || *memberId != stays.memberId {
		t.Fatalf("a folder that another member had a part in: %v", memberId)
	}
	for label, row := range map[string]*protocol.AclRepo{
		"the admin inbox": {Kind: protocol.RepoKind_REPO_KIND_GENERAL, Inbox: protocol.RepoInbox_REPO_INBOX_ADMIN},
		"the Team inbox":  {Kind: protocol.RepoKind_REPO_KIND_GENERAL, Inbox: protocol.RepoInbox_REPO_INBOX_TEAM},
	} {
		row.Admins = stands(stays.member.sidecarId).Admins
		if memberId := storageRepoStays(state, row, stays.next.sidecarId); memberId != nil {
			t.Fatalf("%s stays with whoever left: %s", label, *memberId)
		}
	}
	group := stands(stays.member.sidecarId)
	group.Inbox = protocol.RepoInbox_REPO_INBOX_GROUP
	if memberId := storageRepoStays(state, group, stays.next.sidecarId); memberId == nil || *memberId != stays.memberId {
		t.Fatalf("a group's inbox: %v", memberId)
	}
	machine := with(stays.holder.sidecarId, func(row *bridge.SidecarRow) { row.MemberId, row.TagIds = nil, [][]byte{NewId().Bytes()} })
	if memberId := storageRepoStays(machine, stands(stays.holder.sidecarId), stays.next.sidecarId); memberId == nil || *memberId != (Id{}) {
		t.Fatalf("a folder that only a machine administers: %v", memberId)
	}
}

// The network's mail settings go along though the colleague who made them has left: the way up says before the yes that
// this device becomes an admin of them, and the way home asks. While that colleague's device stands they stay with it.
func TestAMoveTakesTheTeamsMailOfWhoeverLeft(t *testing.T) {
	stays := newStorageStaysTestNet(t)
	net := stays.net
	colleagueId := testConfigId("a colleague")
	net.admitMember(net.owner, colleagueId, bridge.MemberRole_MEMBER_ROLE_ADMIN)
	colleague := net.device("the colleague's device", colleagueId)
	net.admitDevice(net.owner, colleague, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED))
	mailcfgId, now := NewId(), time.UnixMilli(net.timeMs)
	net.mustPost(colleague, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: mailcfgId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_MAILCFG,
	})
	look := func() (home *SidecarMigrationRepo, up *SidecarMigrationRepo) {
		t.Helper()
		state := net.log.State()
		homeRepos, err := storageMigrationWholeReposFrom(state, stays.next.sidecarId, now)
		if err != nil {
			t.Fatal(err)
		}
		upRepos, err := storageMigrationReposFrom(state, stays.next.sidecarId, now)
		if err != nil {
			t.Fatal(err)
		}
		if err := storageUpgradeRights(state, stays.next.sidecarId, upRepos, now); err != nil {
			t.Fatal(err)
		}
		return testStorageRepo(t, homeRepos, mailcfgId), testStorageRepo(t, upRepos, mailcfgId)
	}
	if home, up := look(); home.Stays == nil || *home.Stays != colleagueId || up.Stays == nil || *up.Stays != colleagueId {
		t.Fatalf("with the colleague's device: %+v, %+v", home, up)
	}
	net.revokeLost(net.owner, colleague.sidecarId)
	if home, up := look(); home.Stays != nil || !home.Joins || up.Stays != nil || !up.JoinsAdmins() {
		t.Fatalf("once the colleague has left: %+v, %+v", home, up)
	}
}

// The person reads each of them once, and apart from the others those whose folders no device that is left can move.
func TestAMoveSaysWhoseFoldersStay(t *testing.T) {
	stays := newStorageStaysTestNet(t)
	instance, _, _ := enrolledInstance(t)
	running := newTestStorageSidecar(t, instance, stays.next.sidecarId)
	who := func() []*StorageStaysMember {
		t.Helper()
		state := stays.net.log.State()
		repos, err := storageMigrationWholeReposFrom(state, stays.next.sidecarId, time.UnixMilli(stays.net.timeMs))
		if err != nil {
			t.Fatal(err)
		}
		return running.storageStays(state, repos)
	}
	if said := who(); len(said) != 1 || said[0].MemberId != stays.memberId || said[0].RepoCount != 2 || said[0].NoDevice || said[0].Device {
		t.Fatalf("whose folders stay: %+v", said)
	}
	stays.net.revokeLost(stays.net.owner, stays.member.sidecarId)
	if said := who(); !slices.ContainsFunc(said, func(member *StorageStaysMember) bool { return member.MemberId == stays.memberId && member.NoDevice }) {
		t.Fatalf("whose folders stay for good: %+v", said)
	}
}

// Each member's device finds what it alone may bring: its member's own, and a folder that nobody of the holder's person
// administers. It never takes what the holder moves by itself, unless that one had a day for it.
func TestAMembersDeviceFindsItsOwnPart(t *testing.T) {
	stays := newStorageStaysTestNet(t)
	instance, _, _ := enrolledInstance(t)
	state := stays.net.log.State()
	hosted := StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: storageJoinTestGenesis(stays.net)}
	of := func(device testConfigDevice, source StorageStoreRef, destination StorageStoreRef, age time.Duration) ([]Id, bool) {
		t.Helper()
		running := newTestStorageSidecar(t, instance, device.sidecarId)
		clock := newEvsTestClock()
		clock.advance(time.UnixMilli(stays.net.timeMs).Sub(clock.Now()))
		running.clock = clock
		repos, waits, err := running.partRepos(state, source, destination, age)
		if err != nil {
			t.Fatal(err)
		}
		repoIds := []Id{}
		for _, repo := range repos {
			repoIds = append(repoIds, repo.RepoId)
		}
		return repoIds, waits
	}
	same := func(got []Id, want ...Id) bool {
		slices.SortFunc(got, Id.Cmp)
		slices.SortFunc(want, Id.Cmp)
		return slices.Equal(got, want)
	}
	next, holder := stays.store(stays.next), stays.store(stays.holder)
	if got, _ := of(stays.member, hosted, next, 0); !same(got, stays.vaultId, stays.folderId) {
		// the shared folder is one that the holder's person was asked about
		t.Fatalf("the member's part of a move home: %v", got)
	}
	if got, waits := of(stays.member, holder, hosted, 0); !same(got, stays.vaultId, stays.folderId) || !waits {
		t.Fatalf("the member's part of a move up: %v, %t", got, waits)
	}
	if got, _ := of(stays.holder, hosted, next, 0); !same(got, stays.ownVaultId) {
		t.Fatalf("the person's other device after a move home: %v", got)
	}
	stays.net.mustPost(stays.next, bridge.SignedType_SIGNED_REPO_ADMIN, stays.adds(stays.ownVaultId, stays.next))
	state = stays.net.log.State()
	if got, waits := of(stays.holder, hosted, next, 0); len(got) != 0 || !waits {
		t.Fatalf("what the new holder moves itself: %v, %t", got, waits)
	}
	if got, _ := of(stays.holder, hosted, next, storagePartLeftTime); !same(got, stays.ownVaultId) {
		t.Fatalf("what the new holder left for a day: %v", got)
	}
}

// A store that this device's clients leave for another device's is looked at until nothing is left there, and never one
// that has a way of its own: an island, one that this device takes itself, and one that is in use again.
func TestAStoreThatWasLeftIsKeptToLookAt(t *testing.T) {
	thisId, holderId, nextId := NewId(), NewId(), NewId()
	at := func(mode StorageMode, holderId *Id) storageStateStoreRef {
		return storageStateStoreRef{Mode: mode, HolderId: holderId}
	}
	hosted, first, second := at(StorageModeHosted, nil), at(StorageModeNetwork, &holderId), at(StorageModeNetwork, &nextId)
	record, now := &StorageStateRecord{}, time.UnixMilli(1000)
	record.noteStoreLeft(at(StorageModeIsland, &thisId), first, thisId, now)
	record.noteStoreLeft(hosted, at(StorageModeNetwork, &thisId), thisId, now)
	if len(record.StoresLeft) != 0 {
		t.Fatalf("kept %+v", record.StoresLeft)
	}
	record.noteStoreLeft(hosted, first, thisId, now)
	record.noteStoreLeft(first, second, thisId, now.Add(time.Second))
	if len(record.StoresLeft) != 2 || record.StoresLeft[0].Store.Mode != StorageModeHosted || record.StoresLeft[1].LeftMs != 2000 {
		t.Fatalf("kept %+v", record.StoresLeft)
	}
	if copied := record.clone(); len(copied.StoresLeft) != 2 || !storageSameStore(StorageStoreRef(copied.StoresLeft[1].Store), StorageStoreRef(first)) {
		t.Fatalf("a copy holds %+v", copied.StoresLeft)
	}
	record.noteStoreLeft(second, hosted, thisId, now)
	if len(record.StoresLeft) != 1 || !storageSameStore(StorageStoreRef(record.StoresLeft[0].Store), StorageStoreRef(first)) {
		t.Fatalf("with our servers again it keeps %+v", record.StoresLeft)
	}
}

// A store that is left after a move up waits as long as another member's folder is in use there, with no error, and is
// empty once that one has gone. A folder that nobody knows of is told as before.
func TestAStoreIsNotEmptyWhileAFolderStays(t *testing.T) {
	storageFs, err := NewStorageOsFs(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	backend, err := OpenStorageBackend(storageFs, "store", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	cluster, err := backend.BlobStore().FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	repoId, etag := NewEvsRepoId(), ""
	put := func(state protocol.EvsRepoState, frees protocol.EvsMovedFrees) {
		t.Helper()
		repo := &protocol.EvsRepoObject{RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT, State: state, Format: EvsRepoFormat1}
		if state == protocol.EvsRepoState_EVS_REPO_MOVED {
			repo.MigrationId, repo.MovedTo, repo.MovedFrees = NewId().Bytes(), protocol.EvsStoreMode_EVS_STORE_HOSTED, frees
		}
		body, err := MarshalEvsRepoObject(repo)
		if err != nil {
			t.Fatal(err)
		}
		if etag == "" {
			etag, err = cluster.PutIfNoneMatch(t.Context(), EvsRepoObjectKey(repoId), body, nil)
		} else {
			etag, err = cluster.PutIfMatch(t.Context(), EvsRepoObjectKey(repoId), etag, body, nil)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	stays := func(known bool) (bool, error) {
		return storageHomeEmpty(t.Context(), cluster, func(asked Id) (bool, error) { return known && asked == repoId, nil })
	}
	put(protocol.EvsRepoState_EVS_REPO_ACTIVE, 0)
	if empty, err := stays(true); empty || err != nil {
		t.Fatalf("with a member's folder in use: %t, %v", empty, err)
	}
	if empty, err := stays(false); empty || !errors.Is(err, ErrStorageMigrationState) {
		t.Fatalf("with a folder that nobody knows of: %t, %v", empty, err)
	}
	put(protocol.EvsRepoState_EVS_REPO_MOVED, protocol.EvsMovedFrees_EVS_MOVED_FREES_UNSPECIFIED)
	if empty, err := stays(true); empty || err != nil {
		t.Fatalf("before it is freed: %t, %v", empty, err)
	}
	put(protocol.EvsRepoState_EVS_REPO_MOVED, protocol.EvsMovedFrees_EVS_MOVED_FREES_DONE)
	if empty, err := stays(true); !empty || err != nil {
		t.Fatalf("once it has gone: %t, %v", empty, err)
	}
}
