//go:build !sidecar_http && !ios_extension

// A device the network's store left (§11.13.1's move row; QD-1682): the device that holds the store took it back into its
// own island (storage_migrate_keep.go), and its log says this one is unpaired. It goes on with an island of its own.
//
//	when     a pass of the storage join finds this device's verified state of the store in use holding its own admission
//	         left (SidecarRevoke, reason unpaired) while its clients still use that store, on Community and with no move
//	         of this device's open
//	away     a device that was off, or whose holder went on before it read that far, finds the holder silent: it looks for
//	         the island that lists the store's Genesis and reads there the log to its own end, which an island answers a
//	         device it left (StoragePeerLeft). The log is the one it followed, so only what continues its own pin counts.
//	         It looks as the holder falls silent, then after as long as the silence lasted, between HolderRetryInterval
//	         and HolderRetryMaxInterval, and at once as it is back on the network itself (redialStoreHolder), or as the
//	         holder speaks again after a silence and serves no store (storeHolderHeard)
//	what     a new island, never one this device had before: the store it founded may be the very one that went, and what
//	         an older one held went into the network's. Its directory is drawn first and kept in storage.state
//	         (StoresOwn), then the clients are rebuilt on it, and its follower makes its Genesis as a first use does,
//	         with this device its first Owner, the draft and the anchor its own (own_island_draft, the join anchor's
//	         record), so the enrollment's anchor stays that of the store this device founded
//	order    the directory, the store in use, the Genesis with its anchor before it: a stop between any two leaves what
//	         the next start goes on from, by storage.state alone
//	keeps    the files in its folders, and the changes of files it holds waiting, which become the island's first
//	         content (evs_queue_leave.go). It pairs with the others again as any two islands do, once both sides
//	         compared the numbers
//	named    its person can name the island the network's store before all of that came, which changes its mode in place:
//	         the rest comes onto it as it would have, with what the merges row says (takeLeftNamed)
//	frees    a device that held that store itself, before it went to the one that keeps it, opens it again as a source
//	         alone, since the jobs that free what went run longer than the move (storage_component_source.go)
//	merges   what an island it had before had not given to the store left yet, or its person had left there, goes into
//	         the new island instead, asked for as any merge is (carryLeftMerges)

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The going over, until the island's follower stands. The join pass owns it.
type storageLeaving struct {
	identity *SidecarIdentity
	follower *SidecarConfigFollower
	// the store left, whose queued changes go along: its verified state, its repos' names and its client
	state *ConfigState
	names map[Id]string
	evs   *EvsClient

	start    func() error
	selected bool
	started  bool
}

// Whether the store this device's clients use left it, by that store's own log.
func (self *Sidecar) networkStoreLeft() bool {
	identity := self.currentIdentity()
	inUse, initialized, provisional := self.storageJoinTracked()
	if identity == nil || !initialized || provisional || inUse.Mode != StorageModeNetwork || inUse.HolderId == nil ||
		*inUse.HolderId == identity.SidecarId || len(inUse.GenesisSha256) != sha256.Size {
		return false
	}
	if bytes.Equal(self.storageJoin().takenBack, inUse.GenesisSha256) {
		return true
	}
	state, err := self.verifiedConfigState()
	return err == nil && storageJoinStateOf(state, inUse) && storeLeftDevice(state, identity.SidecarId)
}

// Whether state says its store left sidecarId on an island of its own.
func storeLeftDevice(state *ConfigState, sidecarId Id) bool {
	row := state.SidecarRow(sidecarId)
	return row != nil && configLeftMemberDevice(row) && configUnpairedAdmission(row, sidecarId)
}

// The network store of another device's that this device uses, and how long its holder has not answered, nil for one
// that does.
func (self *Sidecar) silentNetworkStore() (StorageStoreRef, *time.Duration) {
	inUse, initialized, provisional := self.storageJoinTracked()
	identity := self.currentIdentity()
	if identity == nil || !initialized || provisional || inUse.Mode != StorageModeNetwork || inUse.HolderId == nil ||
		*inUse.HolderId == identity.SidecarId || len(inUse.GenesisSha256) != sha256.Size {
		return StorageStoreRef{}, nil
	}
	remote := self.storageRemoteInUse()
	if remote == nil {
		return StorageStoreRef{}, nil
	}
	return inUse, remote.silentFor()
}

// Looks for the island a silent holder's store became (the file header's away row), and answers the wait before the next
// look; false where the holder answers. What a look finds the next pass acts on.
func (self *Sidecar) askStoreTakenBack(ctx context.Context, settings *SidecarStorageSettings, device *SidecarStorageDeviceSettings) (time.Duration, bool) {
	inUse, silentFor := self.silentNetworkStore()
	identity, networkId := self.currentIdentity(), self.NetworkId()
	if silentFor == nil || identity == nil || networkId == nil {
		return 0, false
	}
	defaults := DefaultSidecarStorageSettings()
	least := cmp.Or(max(settings.HolderRetryInterval, 0), defaults.HolderRetryInterval)
	most := max(least, cmp.Or(max(settings.HolderRetryMaxInterval, 0), defaults.HolderRetryMaxInterval))
	wait := min(max(least, *silentFor), most)
	readCtx, cancel := context.WithTimeout(ctx, device.JoinReadTimeout)
	defer cancel()
	candidates, err := self.islandPairingCandidates(readCtx)
	if err != nil {
		if ctx.Err() == nil {
			self.log.Infof("[storage]whether a silent holder took the network's storage back is not known yet: %s", err)
		}
		return wait, true
	}
	for _, candidate := range candidates {
		if candidate.SidecarId == identity.SidecarId || !bytes.Equal(candidate.StoreGenesis, inUse.GenesisSha256) {
			continue
		}
		verified, err := self.storageJoinRead(readCtx, *networkId, &SocketListenerInfo{
			SidecarId: candidate.SidecarId, AppMode: SocketStoreAppModeIsland, StoreGenesis: bytes.Clone(candidate.StoreGenesis),
		}, settings, device)
		if err != nil {
			why := ""
			if cause := SocketDialCause(err); cause != "" {
				why = ": " + cause
			}
			self.log.Infof("[storage]the island a silent holder's store became did not answer: %s%s", err, why)
			continue
		}
		if state, err := self.verifiedConfigState(); err != nil || !verified.state.OnChain(state.Pin()) || !storeLeftDevice(verified.state, identity.SidecarId) {
			continue
		}
		join := self.storageJoin()
		join.takenBack = bytes.Clone(inUse.GenesisSha256)
		join.signal(false)
		break
	}
	return wait, true
}

// Goes over to an island of this device's own, a step further each time; true once its follower stands on it.
func (self *Sidecar) leaveNetworkStore(ctx context.Context) bool {
	join := self.storageJoin()
	identity := self.currentIdentity()
	if leaving := join.leaving; leaving != nil && (identity == nil || identity.SidecarId != leaving.identity.SidecarId ||
		identity.NetworkId != leaving.identity.NetworkId) {
		self.finishLeaving(true)
		return true
	}
	if join.leaving == nil {
		follower := self.ConfigFollower()
		if identity == nil || follower == nil {
			return false
		}
		replica := self.registeredMemberReplica()
		if (replica == nil || replica.follower != follower) && (follower.args == nil || follower.args.PrepareStoreJoin == nil) {
			self.log.Warningf("[storage]the host cannot rebuild its clients for a store of this device's own")
			return false
		}
		leaving := &storageLeaving{identity: identity, follower: follower, evs: self.EvsClient()}
		leaving.state, _ = self.verifiedConfigState()
		leaving.names, _ = self.RepoNames()
		join.leaving = leaving
		join.rebinding.Store(true)
		join.listIdentities.close()
		self.pauseStoreJoinSealing()
		self.log.Infof("[storage]the network's storage went back to the device that holds it: this device goes on with its own")
	}
	leaving := join.leaving
	if leaving.start == nil {
		start, err := self.prepareStorageJoinFollower(ctx, leaving.follower)
		if err != nil {
			self.log.Warningf("[storage]the clients of this device's own store could not be prepared: %v", err)
			return false
		}
		leaving.start = start
	}
	if !leaving.selected {
		if err := leaving.noteQueue(self); err != nil {
			self.log.Warningf("[storage]the changes this device holds waiting could not be noted for its own store: %v", err)
			return false
		}
		if err := self.selectNewIsland(leaving.identity.SidecarId, leaving.state); err != nil {
			self.log.Warningf("[storage]this device's own store was not taken into use: %v", err)
			return false
		}
		leaving.selected = true
	}
	if !leaving.started {
		if err := leaving.start(); err != nil {
			self.log.Warningf("[storage]the clients of this device's own store could not start: %v", err)
			return false
		}
		leaving.started = true
	}
	follower := self.ConfigFollower()
	if follower == nil || follower.Client() == nil {
		return false
	}
	inUse, _ := self.storageJoinInUse()
	if !storageLeavingStands(inUse, leaving.identity.SidecarId, follower.Client().State()) {
		return false
	}
	self.finishLeaving(false)
	return true
}

// Whether the store in use is the one sidecarId went over to, its own, and state that store's log. Its person can name it
// the network's store before the pass that asks this, which changes its mode in place (§11.13.1) and nothing else.
func storageLeavingStands(inUse StorageStoreRef, sidecarId Id, state *ConfigState) bool {
	return (inUse.Mode == StorageModeIsland || inUse.Mode == StorageModeNetwork) && inUse.HolderId != nil && *inUse.HolderId == sidecarId &&
		len(inUse.GenesisSha256) == sha256.Size && state != nil && storageJoinStateOf(state, inUse)
}

// Ends the going over, with its sealing, and wakes what follows the store.
func (self *Sidecar) finishLeaving(cancelled bool) {
	join := self.storageJoin()
	join.leaving, join.takenBack = nil, nil
	self.finishStoreJoinSealing(cancelled)
	join.rebinding.Store(false)
	self.hostedRepos().wentOver()
	self.memberReplicaChanged()
	if component := self.storageComponent(); component != nil {
		component.reconcile()
	}
	self.StorageChanged()
}

// Draws a new island's directory, unless one is begun, and has this device's clients use the store there, which holds
// nothing yet.
func (self *Sidecar) selectNewIsland(sidecarId Id, left *ConfigState) error {
	directory := make([]byte, sha256.Size)
	if _, err := cryptorand.Read(directory); err != nil {
		return err
	}
	var leftSha256 []byte
	if left != nil {
		leftSha256 = bytes.Clone(left.genesisChain[:])
	}
	// before the store in use changes: a join kept would name the network's holder again
	if err := self.forgetStorageJoin(); err != nil {
		return err
	}
	// what our servers have is of a move of the store left. Kept, it would have them asked for the log of the island,
	// which begins with this device alone
	self.hostedRepos().goOver()
	if err := self.updateStorageStateRecord(func(record *StorageStateRecord) {
		if record.ownStoreBegun() == nil {
			record.StoresOwn = append(record.StoresOwn, storageStateOwnStore{
				Directory: directory, LeftSha256: leftSha256, LeftHeld: record.StoreLeft && leftSha256 != nil,
			})
		}
	}); err != nil {
		return err
	}
	if err := func() error {
		tracker := self.storeTracker()
		tracker.notifyLock.Lock()
		defer tracker.notifyLock.Unlock()
		island := StorageStoreRef{Mode: StorageModeIsland, HolderId: &sidecarId}
		// an empty Genesis, not none: the one this device followed is no more the store's
		inUse, _, err := tracker.moveWithNotifyLock(&island, []byte{}, storageSwitchNamed, true)
		if err != nil {
			return err
		}
		if inUse.Mode != StorageModeIsland {
			return ErrStorageMoveOpen
		}
		return nil
	}(); err != nil {
		return err
	}
	// the store this device gave to another answers here no more: the network's log is that one's island now
	if err := self.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.StoreLeft = false
		record.noteOwnIsland(sidecarId)
	}); err != nil {
		return err
	}
	if component := self.storageComponent(); component != nil {
		component.reconcile()
	}
	return nil
}

// The mode last read is the island's of sidecarId, this device: a start before api answers again would else look for the
// store it used until now.
func (self *StorageStateRecord) noteOwnIsland(sidecarId Id) {
	self.LastMode, self.LastHolderId, self.LastHolder = string(StorageModeIsland), &sidecarId, ""
}

// Whether ref is the island this device begins, whose Genesis is still to be made.
func (self *Sidecar) beginsOwnIsland(ref StorageStoreRef) bool {
	identity := self.currentIdentity()
	if identity == nil || ref.Mode != StorageModeIsland || ref.HolderId == nil || *ref.HolderId != identity.SidecarId || len(ref.GenesisSha256) != 0 {
		return false
	}
	record, err := self.storageStateRecord()
	return err == nil && record.ownStoreBegun() != nil
}

// Makes the Genesis of the island this device begins, with its first configuration, or finishes one an earlier start
// kept the draft of.
func (follower *SidecarConfigFollower) beginOwnIsland() error {
	running := follower.sidecar
	identity := running.currentIdentity()
	if identity == nil || follower.ctx == nil {
		return ErrSidecarNoIdentity
	}
	ctx, cancel := context.WithTimeout(follower.ctx, follower.settings.AnchorReadTimeout)
	defer cancel()
	source, err := running.firstUseStore(identity.NetworkId)
	if err != nil {
		return err
	}
	if !running.beginsOwnIsland(source.handle.Ref()) {
		return ErrStorageMoveUnnamed
	}
	source.keepAnchor = func(genesisSha256 []byte, head *bridge.AuthPin) error {
		if head.GetVersion() == 0 || len(head.GetChain()) != sha256.Size {
			return ErrSidecarAnchorMalformed
		}
		store, networkId, err := running.storageStateStore()
		if err != nil {
			return err
		}
		if networkId != source.identity.NetworkId {
			return ErrSidecarAnchorMismatch
		}
		keySha256 := sha256.Sum256(source.identity.IdentityPublicKey)
		return writeStorageJoinAnchor(store, &storageJoinAnchorRecord{
			Version: storageJoinAnchorRecordVersion, HolderId: source.identity.SidecarId, SidecarId: source.identity.SidecarId,
			IdentitySha256: keySha256[:], GenesisSha256: bytes.Clone(genesisSha256),
			HeadVersion: head.GetVersion(), HeadChain: bytes.Clone(head.GetChain()),
		})
	}
	logClient, err := source.handle.LogClient()
	if err != nil {
		return err
	}
	projection, err := logClient.ReadConfigProjection(ctx, 0)
	if projection == nil {
		projection = &ConfigProjection{}
	}
	err = follower.trustFirstOwnerGenesis(ctx, source, projection, err)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return ErrStorageStoreUnreachable
	}
	return err
}

// Whether inUse, the store in use, is an island this device began once a store left it, which its person has named the
// network's store since.
func (self *Sidecar) storageNamedOwnIsland(inUse StorageStoreRef) bool {
	identity := self.currentIdentity()
	if identity == nil || inUse.Mode != StorageModeNetwork || inUse.HolderId == nil || *inUse.HolderId != identity.SidecarId {
		return false
	}
	record, err := self.storageStateRecord()
	return err == nil && record.beganOwnStore(inUse.GenesisSha256)
}

// Whether the store in use takes what waited for one that left this device: its own island, by either name.
func (self *Sidecar) storageTakesLeft() bool {
	if self.storageJoinHoldsIsland() {
		return true
	}
	inUse, initialized := self.storageJoinInUse()
	return initialized && self.storageNamedOwnIsland(inUse)
}

// Brings what waited for this device's own island onto it once it is the network's store (the file header's named row),
// true where nothing of it waits any more and on every other store.
func (self *Sidecar) takeLeftNamed(ctx context.Context) bool {
	inUse, initialized := self.storageJoinInUse()
	if !initialized || !self.storageNamedOwnIsland(inUse) {
		return true
	}
	carried, taken := self.carryLeftMerges(), self.takeQueueLeft(ctx)
	return carried && taken
}

// Has each unfinished merge into the store that left this device go into the island it uses since, true once none is
// left that does not.
func (self *Sidecar) carryLeftMerges() bool {
	engine := self.StorageMigrations()
	inUse, initialized := self.storageJoinInUse()
	record, err := self.storageStateRecord()
	if engine == nil || !initialized || err != nil || len(inUse.GenesisSha256) != sha256.Size ||
		inUse.Mode != StorageModeIsland && !self.storageNamedOwnIsland(inUse) {
		return true
	}
	for _, own := range record.StoresOwn {
		if !bytes.Equal(own.GenesisSha256, inUse.GenesisSha256) || len(own.LeftSha256) != sha256.Size {
			continue
		}
		if err := engine.carryMerges(own.LeftSha256, inUse); err != nil {
			self.log.Warningf("[storage]what this device had not merged yet does not go into its own storage yet: %v", err)
			return false
		}
	}
	return true
}

// Names island as the destination of each merge into the log of leftSha256, from its start: the source still has every
// repo that was not freed, and what the person answered was about the other store's repos.
func (self *StorageMigrationEngine) carryMerges(leftSha256 []byte, island StorageStoreRef) error {
	migrations, err := self.List()
	if err != nil {
		return err
	}
	for _, listed := range migrations {
		if !storageMergeLeftBehind(listed, leftSha256, island) {
			continue
		}
		if err := func() error {
			release, err := self.claimRun(listed.MigrationId)
			if err != nil {
				return err
			}
			defer release()
			migration, err := self.Get(listed.MigrationId)
			if err != nil || !storageMergeLeftBehind(migration, leftSha256, island) {
				return err
			}
			migration.State, migration.Error = SidecarMigrationPending, ""
			migration.Destinations, migration.Destination = []StorageStoreRef{island.clone()}, nil
			migration.Clashes, migration.Detected, migration.DestinationExportMillis = nil, false, 0
			migration.NeedsReview, migration.Reviewed, migration.NamesCarried = false, false, false
			migration.Readmit, migration.AdmissionsPrepared, migration.RoomByteCount = nil, false, -1
			migration.Repos, migration.ByteCount = storageReposLeftBehind(migration), 0
			for _, repo := range migration.Repos {
				migration.ByteCount += repo.ByteCount
			}
			return self.save(migration)
		}(); err != nil {
			return err
		}
	}
	return nil
}

// Whether migration, a merge, still has repos for the log of leftSha256, which island takes the place of.
func storageMergeLeftBehind(migration *SidecarMigration, leftSha256 []byte, island StorageStoreRef) bool {
	return !migration.Whole && len(migration.Destinations) == 1 && bytes.Equal(migration.Destinations[0].GenesisSha256, leftSha256) &&
		!migration.Destinations[0].Equal(island) &&
		storageMigrateCheckHolders(migration.Source, island) == nil && 0 < len(storageReposLeftBehind(migration))
}

// The repos of migration that its source still has whole, as before their move began.
func storageReposLeftBehind(migration *SidecarMigration) []*SidecarMigrationRepo {
	repos := []*SidecarMigrationRepo{}
	for _, repo := range migration.Repos {
		if repo.Step == SidecarMigrationStepFreed || repo.canDeliverWithoutSource() {
			continue
		}
		kept := repo.clone()
		kept.Step, kept.Take = SidecarMigrationStepNone, false
		kept.SourceCutId, kept.ActivationDigest = nil, nil
		// what the left store took by then is not in the island
		kept.MergeBeganMillis, kept.BroughtGitRefs = 0, nil
		kept.BoundaryFiled, kept.GrantsRefiled, kept.ListenerMergeApplied = false, false, false
		kept.ClashId, kept.SameId, kept.Forks = nil, "", nil
		kept.GroupAddress, kept.MismatchKey, kept.Error = "", "", ""
		repos = append(repos, kept)
	}
	return repos
}
