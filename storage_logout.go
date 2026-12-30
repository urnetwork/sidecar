//go:build !sidecar_http && !ios_extension

// Whose the store on this device is, read for a sign-out (owner decision 1187; identity_logout_storage.go). On Community
// a network's files are on its devices alone, so a sign-out could take the only copy, or everybody's.
//
// The answer comes from the store's own log on its disk, never from the log this device follows: after an upgrade or a
// move the two are different stores.
//
//	own      no other device and no other person stands in that log. An old device that a start over keeps here is no
//	         other: nobody else has its keys, and a sign-out takes them too. And whoever stands there, once this device
//	         was removed from the network: it serves nobody any more, and held back it could never come in again
//	shared   another does, however long it has been offline
//	unknown  the stores here can't be listed, or one is open that isn't listed, the store doesn't open, as on a host with
//	         no engines, its log doesn't read, a move's second store stands beside it, or a move out of the store this
//	         device left isn't finished
//	none     no directory, a log not begun, or a store whose every repo a finished move freed: what is left there is
//	         nobody's any more, and it goes unasked. A move leaves out a vault that nothing was saved in, which an app
//	         makes by itself, so such a vault is nothing here either. A store that another device fetched whole says
//	         itself that every folder went (gaveAll)
//
// The store this device left stays open here as its move's source, after the move too (storage_component_source.go), and
// is read through that opening: another one would meet this device's own lock.
//
// An enclave's store is on a volume that outlives the enclave's sign-out, so it is no part of this. Any other host that
// keeps its stores on a file system of its own, as a browser's, lets a sign-out list and remove them there
// (StorageFsStores). One that doesn't answers unknown while a store is open.

package sidecar

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// A StorageFs that can say which stores it keeps and remove one: what a host whose stores are not under the instance's
// directory gives for a sign-out to take them.
type StorageFsStores interface {
	// The names of the stores it keeps, as OpenStorageRoot takes them; none is no error.
	StorageRoots() ([]string, error)
	// Removes everything of one store durably, and is nil where there is none. Called only while the store is closed. Cut
	// short, it leaves the name in StorageRoots, and the next call finishes it.
	RemoveStorageRoot(directory string) error
}

// Hands the sidecar the storage component's ways to reach stores for a sign out or an erase.
func init() {
	sidecarStoreAtElsewhere = func(sidecar *Sidecar) func(networkId Id, placeId Id) error {
		storage := sidecar.storageComponent()
		if storage == nil {
			return nil
		}
		return storage.storeAtElsewhere()
	}
	sidecarStoresElsewhere = func(sidecar *Sidecar) func(networkId Id, inUse []Id) error {
		storage := sidecar.storageComponent()
		if storage == nil {
			return nil
		}
		return storage.removeStoresElsewhere()
	}
	sidecarStoreIsAt = func(sidecar *Sidecar, networkId Id, placeId Id) (bool, error) {
		if storage := sidecar.storageComponent(); storage != nil && storage.fs != nil {
			return storage.storeIsAt(networkId, placeId)
		}
		return sidecar.instance.storeIsAt(networkId, placeId)
	}
	sidecarStorageAt = func(ctx context.Context, sidecar *Sidecar, networkId Id, placeId Id) (*SidecarLogoutStorage, error) {
		storage := sidecar.storageComponent()
		if storage == nil {
			return nil, errStorageNoEngines
		}
		return storage.oldStorage(ctx, networkId, placeId)
	}
	sidecarLogoutStorage = func(ctx context.Context, sidecar *Sidecar, networkId Id) (*SidecarLogoutStorage, error) {
		storage := sidecar.storageComponent()
		if storage == nil {
			return &SidecarLogoutStorage{State: SidecarLogoutStorageNone}, nil
		}
		return storage.logoutStorage(ctx, networkId)
	}
	sidecarLogoutStorageStill = func(sidecar *Sidecar) (release func(), ended bool) {
		storage := sidecar.storageComponent()
		if storage == nil || storage.restoreRun == nil {
			return func() {}, false
		}
		return storage.restoreRun.still()
	}
}

// The store at the directory's name can't be read for a sign-out now.
var errStorageLogoutUnread = errors.New("the store on this device isn't open to read")

// What the network's stores on this device hold and who uses them, or that this can't be told now.
func (self *storageComponent) logoutStorage(ctx context.Context, networkId Id) (*SidecarLogoutStorage, error) {
	none := &SidecarLogoutStorage{State: SidecarLogoutStorageNone}
	unknown := &SidecarLogoutStorage{State: SidecarLogoutStorageUnknown}
	if _, confined := self.fs.(storageIndexerVolume); confined {
		return none, nil
	}
	if _, listed := self.fs.(StorageFsStores); self.fs != nil && !listed {
		if self.held() == nil {
			return none, nil
		}
		return unknown, nil
	}
	names, err := self.heldStoreNames(networkId)
	if err != nil {
		// a store may be there all the same, so the person can still leave it here
		self.sidecar.log.Warningf("[storage]a sign-out can't list the stores here: %s", err)
		return unknown, nil
	}
	if service := self.held(); service != nil && !slices.Contains(names, service.Directory()) {
		self.sidecar.log.Warningf("[storage]a sign-out doesn't find the store here that is open")
		return unknown, nil
	}
	placeIds, left := []Id{{}}, false
	if document := self.sidecar.instance.currentDocument(); document != nil {
		left = 0 <= document.leftStoresIndex(networkId)
		if known := document.storePlaceIds(networkId); 0 < len(known) {
			placeIds = known
		}
	}
	held, brought := none, self.broughtStoreName(networkId, placeIds)
	if brought != "" {
		one, err := self.readHeldStore(ctx, networkId)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			self.sidecar.log.Warningf("[storage]a sign-out can't read who uses the store that a move brought: %s", err)
			return unknown, nil
		}
		if one.State == SidecarLogoutStorageUnknown {
			return one, nil
		}
		record, err := self.sidecar.storageStateRecord()
		if err != nil {
			return unknown, nil
		}
		if one.State == SidecarLogoutStorageNone && record.arrivingAt(self.sidecar.currentIdentity()) != nil {
			// its log isn't here yet
			unknown.Moving = true
			return unknown, nil
		}
		self.countAsRemoved(one)
		held = one
		names = slices.DeleteFunc(names, func(name string) bool { return name == brought })
	}
	for i, placeId := range placeIds {
		named := slices.Index(names, storePlaceName(networkId, placeId))
		if named < 0 {
			continue
		}
		names = slices.Delete(names, named, named+1)
		read := self.readHeldStore
		if 0 < i || brought != "" {
			read = func(ctx context.Context, networkId Id) (*SidecarLogoutStorage, error) {
				return self.readStoreAt(ctx, networkId, placeId)
			}
		}
		one, err := read(ctx, networkId)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			self.sidecar.log.Warningf("[storage]a sign-out can't read who uses the store: %s", err)
			return unknown, nil
		}
		if one.State == SidecarLogoutStorageUnknown {
			return one, nil
		}
		if 0 < i && one.State != SidecarLogoutStorageNone {
			one.OlderCount = 1
		} else {
			self.countAsRemoved(one)
		}
		held = held.with(one)
	}
	if slices.ContainsFunc(names, func(name string) bool { return !isStoreRoomName(name, networkId) }) {
		// a second store of no device here: what an earlier sign-out left, or a move's
		unknown.Moving = !left
		return unknown, nil
	}
	return held, nil
}

// Says of one, this device's own storage, that nobody else uses it once this device was removed from the network, whoever its
// log names: by its own log, or by our servers' word alone.
func (self *storageComponent) countAsRemoved(one *SidecarLogoutStorage) {
	switch {
	case one.State == SidecarLogoutStorageNone:
	case self.sidecar.lifecycleState() == SidecarStateRevoked:
		one.State, one.Removed = SidecarLogoutStorageOwn, true
	case self.sidecar.refusedAsRevoked():
		one.State, one.Removed, one.RemovedByServers = SidecarLogoutStorageOwn, true, true
	}
}

// The directory of the store that this device holds where it is at none of placeIds: a move, or the taking over of a full
// copy, brought the network's storage there for good. "" for a store at a place, and for none.
func (self *storageComponent) broughtStoreName(networkId Id, placeIds []Id) string {
	service := self.held()
	if service == nil || slices.ContainsFunc(placeIds, func(placeId Id) bool { return service.Directory() == storePlaceName(networkId, placeId) }) {
		return ""
	}
	return service.Directory()
}

// Reads the store at placeId's place, which is no device's in place here (KeptStorageContents).
func (self *storageComponent) oldStorage(ctx context.Context, networkId Id, placeId Id) (*SidecarLogoutStorage, error) {
	there, err := self.storeIsAt(networkId, placeId)
	if err != nil {
		return nil, err
	}
	if !there {
		return &SidecarLogoutStorage{State: SidecarLogoutStorageNone}, nil
	}
	return self.readStoreAt(ctx, networkId, placeId)
}

// Whether the store at placeId's place is here, by its name.
func (self *storageComponent) storeIsAt(networkId Id, placeId Id) (bool, error) {
	_, confined := self.fs.(storageIndexerVolume)
	if _, listed := self.fs.(StorageFsStores); confined || self.fs != nil && !listed {
		return false, errStorageLogoutUnread
	}
	names, err := self.heldStoreNames(networkId)
	return slices.Contains(names, storePlaceName(networkId, placeId)), err
}

// Both storages as one, which go together or not at all: shared as soon as one is.
func (self *SidecarLogoutStorage) with(other *SidecarLogoutStorage) *SidecarLogoutStorage {
	switch {
	case self.State == SidecarLogoutStorageNone:
		return other
	case other.State == SidecarLogoutStorageNone:
		return self
	}
	both := *self
	if other.State == SidecarLogoutStorageShared {
		both.State = SidecarLogoutStorageShared
	}
	both.FolderCount += other.FolderCount
	both.MailboxCount += other.MailboxCount
	both.VaultCount += other.VaultCount
	both.StoreByteCount += other.StoreByteCount
	both.OlderCount += other.OlderCount
	both.Others = slices.Concat(self.Others, other.Others)
	return &both
}

// The directories this device keeps of networkId's stores: the current one, and a move's second one.
func (self *storageComponent) heldStoreNames(networkId Id) ([]string, error) {
	names := []string{}
	if stores, ok := self.fs.(StorageFsStores); ok {
		roots, err := stores.StorageRoots()
		if err != nil {
			return nil, err
		}
		names = roots
	} else if stateDirectory := self.sidecar.storageStateDirectory(); stateDirectory != "" {
		entries, err := os.ReadDir(filepath.Join(stateDirectory, storeTreeName))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, storeFault(err)
		}
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
	}
	return networkStoreNamesOf(names, networkId, nil), nil
}

// removeStoresElsewhere for the one store at a place.
func (self *storageComponent) storeAtElsewhere() func(networkId Id, placeId Id) error {
	stores, ok := self.fs.(StorageFsStores)
	if _, confined := self.fs.(storageIndexerVolume); !ok || confined {
		return nil
	}
	return func(networkId Id, placeId Id) error {
		return stores.RemoveStorageRoot(storePlaceName(networkId, placeId))
	}
}

// Removes every store of a network from the host's own file system, nil where they are under the instance's directory, or
// on an enclave's volume. One that something still has open keeps none of the others here.
func (self *storageComponent) removeStoresElsewhere() func(networkId Id, inUse []Id) error {
	stores, ok := self.fs.(StorageFsStores)
	if _, confined := self.fs.(storageIndexerVolume); !ok || confined {
		return nil
	}
	return func(networkId Id, inUse []Id) error {
		names, err := self.heldStoreNames(networkId)
		if err != nil {
			return err
		}
		var refused error
		for _, name := range networkStoreNamesOf(names, networkId, inUse) {
			refused = errors.Join(refused, stores.RemoveStorageRoot(name))
		}
		return refused
	}
}

// Reads the network's current store by its own log: the one this component serves, or, where the mode says another
// device or the service holds the network now, the one left here, opened for the read alone.
func (self *storageComponent) readHeldStore(ctx context.Context, networkId Id) (*SidecarLogoutStorage, error) {
	if service := self.held(); service != nil {
		return self.readStoreOf(ctx, networkId, service)
	}
	if !self.holdsStores() {
		return nil, errStorageNoEngines
	}
	if hold, _, err := self.holds(); err != nil || hold {
		// it should be open and isn't: opening it here too would race the component for the store's lock
		return nil, errors.Join(errStorageLogoutUnread, err)
	}
	return self.readStoreAt(ctx, networkId, self.storePlaceId(networkId))
}

// Reads the store at placeId's place, which isn't the one this component serves, by its own log. The one it keeps open as a
// move's source (storage_component_source.go) is read there, since its lock refuses a second opening; the source's openLock
// keeps that one from opening or closing meanwhile.
func (self *storageComponent) readStoreAt(ctx context.Context, networkId Id, placeId Id) (*SidecarLogoutStorage, error) {
	self.source.openLock.Lock()
	defer self.source.openLock.Unlock()
	if source := self.openSourceAt(storePlaceName(networkId, placeId)); source != nil {
		return self.readStoreOf(ctx, networkId, source)
	}
	service, err := self.openStoreToRead(ctx, networkId, placeId)
	if err != nil {
		return nil, err
	}
	held, err := self.readStoreOf(ctx, networkId, service)
	return held, errors.Join(err, service.Close())
}

// Opens the store at placeId's place for a read of its log alone: nothing serves it and no job runs. It makes the place
// where there is none, so the caller looks first. ErrStorageHeld while anything else has it open.
func (self *storageComponent) openStoreToRead(ctx context.Context, networkId Id, placeId Id) (StorageHeld, error) {
	keeper := self.keeper()
	if keeper == nil {
		return nil, errStorageNoEngines
	}
	settings := *self.sidecar.storageSettings()
	return keeper.OpenHeld(ctx, &StorageHeldArgs{
		NetworkId: networkId, PlaceId: placeId, Settings: &settings, ReadOnly: true, Host: storageHeldHost{sidecar: self.sidecar},
	})
}

// Reads what the store holds, a store with no Genesis being empty.
func (self *storageComponent) readStoreOf(ctx context.Context, networkId Id, service StorageHeld) (*SidecarLogoutStorage, error) {
	state, err := service.LogState(ctx)
	if err != nil {
		return nil, err
	}
	if state == nil {
		// no Genesis, so no repo: the empty store every device opens before its first use
		return &SidecarLogoutStorage{State: SidecarLogoutStorageNone}, nil
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, err
	}
	identity := self.sidecar.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	ownIds := []Id{}
	if document := self.sidecar.instance.currentDocument(); document != nil {
		ownIds = document.retainedDeviceIds(networkId)
	}
	ownIds = append(ownIds, identity.SidecarId)
	if cleans, err := self.cleansUp(service, state); err != nil {
		return nil, err
	} else if cleans != nil && cleans.leavesStore() {
		return &SidecarLogoutStorage{State: SidecarLogoutStorageNone}, nil
	} else if cleans != nil {
		return &SidecarLogoutStorage{State: SidecarLogoutStorageUnknown, Moving: true}, nil
	}
	if service == self.held() {
		if gave, err := self.gaveAll(ctx); err != nil {
			return nil, err
		} else if gave {
			return &SidecarLogoutStorage{State: SidecarLogoutStorageNone}, nil
		}
	}
	freed, moving, err := self.freedRepos(state, ownIds)
	if err != nil {
		return nil, err
	}
	if err := addUnusedVaults(ctx, service, acl, freed); err != nil {
		return nil, err
	}
	if storageLogoutMoved(acl, freed) {
		return &SidecarLogoutStorage{State: SidecarLogoutStorageNone}, nil
	}
	status, err := service.Status()
	if err != nil {
		return nil, err
	}
	waitsFor, err := service.AloneWaitsFor(ctx)
	if err != nil {
		return nil, err
	}
	held := storageLogoutOf(state, acl, ownIds)
	held.StoreByteCount = status.StoreBytes
	if held.State == SidecarLogoutStorageOwn && service != self.held() {
		misses, err := storageLogoutLeavesAny(ctx, service, acl, freed)
		if err != nil {
			return nil, err
		}
		if !misses {
			return &SidecarLogoutStorage{State: SidecarLogoutStorageNone}, nil
		}
	}
	if waitsFor != nil {
		// it serves nobody whom the export brought, and the person said at the restore that none of them is left
		held.State, held.Others = SidecarLogoutStorageOwn, nil
	}
	if moving && held.State == SidecarLogoutStorageOwn && service != self.held() {
		return &SidecarLogoutStorage{State: SidecarLogoutStorageUnknown, Moving: true}, nil
	}
	self.nameLogoutOthers(held.Others)
	return held, nil
}

// What a store whose log stands at state holds and who uses it. ownIds are the old devices kept here, and last this one.
func storageLogoutOf(state *ConfigState, acl *AclState, ownIds []Id) *SidecarLogoutStorage {
	held := &SidecarLogoutStorage{State: SidecarLogoutStorageOwn, Others: storageLogoutOthers(state, ownIds)}
	if 0 < len(held.Others) {
		held.State = SidecarLogoutStorageShared
	}
	for _, repoId := range acl.RepoIds() {
		repo := acl.Repo(repoId)
		if repo.GetDeletion() != nil {
			continue
		}
		switch repo.GetKind() {
		case protocol.RepoKind_REPO_KIND_GENERAL:
			held.FolderCount += 1
		case protocol.RepoKind_REPO_KIND_MAILBOX:
			held.MailboxCount += 1
		case protocol.RepoKind_REPO_KIND_VAULT:
			held.VaultCount += 1
		}
	}
	return held
}

// The repos that finished moves of this device freed from its store whose log stands at state, and whether a move out of it
// isn't finished. ownIds are the ids this device has had in the network. A network's storage that moves whole keeps its log,
// so the stores it was in are told apart by who held them, and the last move decides: what came to this device, or came
// back to it, is here again, from that move's change-over on.
func (self *storageComponent) freedRepos(state *ConfigState, ownIds []Id) (freed map[Id]bool, moving bool, err error) {
	engine := self.sidecar.StorageMigrations()
	if engine == nil {
		return nil, false, nil
	}
	migrations, err := engine.List()
	if err != nil {
		return nil, false, err
	}
	isHere := func(store StorageStoreRef) bool {
		return slices.Equal(store.GenesisSha256, state.genesisChain[:]) &&
			slices.ContainsFunc(ownIds, func(ownId Id) bool { return logoutHeldStore(ownId, store) })
	}
	freed = map[Id]bool{}
	for _, migration := range migrations {
		if migration.Destination != nil && isHere(*migration.Destination) {
			for _, repo := range migration.Repos {
				if migration.logoutBrings(repo) {
					delete(freed, repo.RepoId)
				}
			}
		}
		if !slices.Equal(migration.Source.GenesisSha256, state.genesisChain[:]) {
			continue
		}
		if migration.State != SidecarMigrationDone {
			// what a person sees as done has moved, though its run still cleans up here
			moving = moving || migration.shownState() != SidecarMigrationDone
			continue
		}
		if !isHere(migration.Source) {
			continue
		}
		for _, repo := range migration.Repos {
			if repo.Step == SidecarMigrationStepFreed {
				freed[repo.RepoId] = true
			}
		}
	}
	return freed, moving, nil
}

// The move to our servers that brought everything out of this store, whose log stands at state, and still cleans up in it
// (storage_upgrade_clean.go); nil for none. For some minutes, and for up to 7 days after a folder was deleted there, the store
// stays the one in use here, though everybody finds the folders with our servers by then. It is nobody's only copy, and no
// longer what the others use. But until its end is in the log the other devices wait for this one, so the move isn't finished
// before that. Nil too while another member's folders are still in use here, until that person's own device brings them
// (storage_stays.go).
func (self *storageComponent) cleansUp(service StorageHeld, state *ConfigState) (*SidecarMigration, error) {
	engine, identity := self.sidecar.StorageMigrations(), self.sidecar.currentIdentity()
	if engine == nil || identity == nil {
		return nil, nil
	}
	migrations, err := engine.List()
	if err != nil {
		return nil, err
	}
	for _, migration := range migrations {
		if !migration.cleansUpAt(identity.SidecarId) || !slices.Equal(migration.Source.GenesisSha256, state.genesisChain[:]) {
			continue
		}
		if left := migration.Upgrade.LeftStore; left != "" && left != service.Directory() || slices.ContainsFunc(migration.Repos, migration.repoStays) {
			return nil, nil
		}
		return migration, nil
	}
	return nil, nil
}

// Whether nothing is left of the storage that this device gave whole to another one (StoreLeft), by the store's own word:
// every folder went there, but for a vault that nothing was saved in and a list of what the devices serve. The record of
// the move can't tell: another device makes it, and it ends here as this device's clients go over, with folders still on
// their way. False while a move of that storage isn't finished here, and where another program has the store open.
func (self *storageComponent) gaveAll(ctx context.Context) (bool, error) {
	record, err := self.sidecar.storageStateRecord()
	service, identity := self.Service(), self.sidecar.currentIdentity()
	if err != nil || !record.StoreLeft || service == nil || identity == nil {
		return false, err
	}
	moved, err := service.ConfigSequencer().MovedTo(ctx, service.networkId)
	if err != nil || moved == nil || moved.HolderId == (Id{}) || moved.HolderId == identity.SidecarId {
		return false, err
	}
	state, err := service.LogState(ctx)
	if err != nil || state == nil {
		return false, err
	}
	if engine := self.sidecar.StorageMigrations(); engine != nil {
		migrations, err := engine.List()
		if err != nil {
			return false, err
		}
		isOf := func(store *StorageStoreRef) bool {
			return store != nil && slices.Equal(store.GenesisSha256, state.genesisChain[:])
		}
		if slices.ContainsFunc(migrations, func(migration *SidecarMigration) bool {
			return migration.State != SidecarMigrationDone && (isOf(&migration.Source) || isOf(migration.Destination))
		}) {
			return false, nil
		}
	}
	acl, err := state.Acl()
	if err != nil {
		return false, err
	}
	cluster, err := service.backend.BlobStore().FirstCluster()
	if err != nil {
		return false, err
	}
	folders, err := storageFormerFolders(ctx, cluster, nil)
	if err != nil {
		return false, err
	}
	for _, folder := range folders {
		kind := acl.Repo(folder.repoId).GetKind()
		if folder.state != protocol.EvsRepoState_EVS_REPO_ACTIVE || kind != protocol.RepoKind_REPO_KIND_VAULT && kind != protocol.RepoKind_REPO_KIND_LISTENERS {
			return false, nil
		}
		if kind == protocol.RepoKind_REPO_KIND_LISTENERS {
			continue
		}
		if used, err := service.RepoHasRefs(ctx, folder.repoId); err != nil || used {
			return false, err
		}
	}
	return true, nil
}

// Adds to freed, where a move freed any repo of the store, each vault that nothing was ever saved in: a move leaves it out
// (StorageMigrationProposal.LeaveEmptyVaults).
func addUnusedVaults(ctx context.Context, service StorageHeld, acl *AclState, freed map[Id]bool) error {
	if len(freed) == 0 {
		return nil
	}
	for _, repoId := range acl.RepoIds() {
		if repo := acl.Repo(repoId); freed[repoId] || repo.GetKind() != protocol.RepoKind_REPO_KIND_VAULT || repo.GetDeletion() != nil {
			continue
		}
		used, err := service.RepoHasRefs(ctx, repoId)
		if err != nil {
			return err
		}
		if !used {
			freed[repoId] = true
		}
	}
	return nil
}

// Whether every repo the store's log names is freed, but for its config, which each store keeps of its own. A repo the
// person left behind, or one made since, is still here alone.
func storageLogoutMoved(acl *AclState, freed map[Id]bool) bool {
	if len(freed) == 0 {
		return false
	}
	configRepoId, _ := acl.ConfigRepoId()
	return !slices.ContainsFunc(acl.RepoIds(), func(repoId Id) bool {
		return repoId != configRepoId && !freed[repoId] && acl.Repo(repoId).GetDeletion() == nil
	})
}

// Whether the store a device left, by a join as by a move, still has anything that somebody would miss: a repo that isn't
// its config, that no finished move freed and that is no list of what the devices serve, which they write anew. A vault
// that nothing was saved in, which an app makes by itself, is none either. A device with nothing else of its own brings
// nothing to the storage it joins, so no move is recorded there (StorageMigrationProposal.LeaveEmptyVaults).
func storageLogoutLeavesAny(ctx context.Context, service StorageHeld, acl *AclState, freed map[Id]bool) (bool, error) {
	configRepoId, _ := acl.ConfigRepoId()
	for _, repoId := range acl.RepoIds() {
		repo := acl.Repo(repoId)
		if repoId == configRepoId || freed[repoId] || repo.GetDeletion() != nil || repo.GetKind() == protocol.RepoKind_REPO_KIND_LISTENERS {
			continue
		}
		if repo.GetKind() != protocol.RepoKind_REPO_KIND_VAULT {
			return true, nil
		}
		if used, err := service.RepoHasRefs(ctx, repoId); err != nil || used {
			return used, err
		}
	}
	return false, nil
}

// Every device and person of state but ownIds' (storageLogoutOf), in one order. A person's temporary device is left out: it
// is run by a device that stands here itself, and ends with its work.
func storageLogoutOthers(state *ConfigState, ownIds []Id) []SidecarLogoutOther {
	memberId := Id{}
	others := []SidecarLogoutOther{}
	withDevice := map[Id]bool{}
	for _, ownId := range ownIds {
		// a new device that nobody let in yet has no row
		if ownMemberId, _ := configRowMember(state.SidecarRow(ownId)); ownMemberId != (Id{}) {
			memberId = ownMemberId
			withDevice[ownMemberId] = true
		}
	}
	for _, otherId := range state.SidecarIds() {
		row := state.SidecarRow(otherId)
		otherMemberId, untagged := configRowMember(row)
		if slices.Contains(ownIds, otherId) || row.GetRevokedAt() != 0 || untagged && row.GetEphemeral() {
			continue
		}
		withDevice[otherMemberId] = true
		others = append(others, SidecarLogoutOther{SidecarId: otherId, MemberId: otherMemberId, Mine: untagged && otherMemberId == memberId})
	}
	for _, otherMemberId := range state.MemberIds() {
		if !withDevice[otherMemberId] {
			others = append(others, SidecarLogoutOther{MemberId: otherMemberId})
		}
	}
	return others
}

// Gives each device its name where this device knows it.
func (self *storageComponent) nameLogoutOthers(others []SidecarLogoutOther) {
	devices, err := self.sidecar.Devices()
	if err != nil {
		return
	}
	names := map[Id]string{}
	for _, device := range devices {
		names[device.SidecarId] = device.Name
	}
	for i := range others {
		others[i].Name = names[others[i].SidecarId]
	}
}
