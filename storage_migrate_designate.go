//go:build !sidecar_http && !ios_extension

// The moves a store indexer's designation and a store move make (STORAGE-814 T48; §11.13.1's designate, join, move and
// bar rows; D-EVS-77, D-TEAM-36, D-TEAM-42; owner decision 816's answers 19 and 21): each recorded as a pending
// migration in the mover's engine, so the bar shows it and the wizard drives it.
//
//	designated  the designating device's island, whose own verified log designates another device the store indexer
//	            (an IndexerSet with store). It becomes the network store in place and the device named takes it over
//	            (storage_give_island.go), so nothing is recorded here, and a move an older build recorded is taken back.
//	            Only one named to the indexer enclave, which takes nothing over, is recorded as the island's own whole
//	            move (ProposeStorageMoves, at each limits answer): source this device's island, destination the network
//	            store at that holder under the island's Genesis, which the store continues
//	join        every other island moves in as a merge (§7.9's merge row), proposed as its device's join to the network
//	            store completes, while its island's verified log can still list its repos (proposeIslandMerge,
//	            storage_join.go's storageJoinComplete): source this device's island under its own Genesis, destination
//	            the store joined under the store's. A proposal that cannot be recorded holds the join, as one does
//	            whose island's log this device has not read again since it started, so no island's content is left with
//	            no bar. An island with no repo but vaults, which a device makes before anybody wrote
//	            (record_vault_member.go), is decided once this device's clients of it are retired and their writes
//	            answered: nothing written records no move, and a first save that lands during the join, or still waits
//	            here for its push, does (proposeClosedIslandMerge). While the engine has no merge to give, a device whose
//	            island holds anything doesn't join (storage_join_keep.go). An island joining the hosted log records its
//	            merge the same way, as an upgrade's (storage_join_hosted.go)
//	follow      a merge no run has part done goes where its destination went: the store in use of the same Genesis,
//	            once that store moved whole (followMergeDestinations)
//	move        the person's act on the device holding the network store (ProposeStoreMove; the driver's route,
//	            storage_migrate_remote.go): the whole store to another indexer (store_moved), to one device's island
//	            (store_removed), or off a holder whose provider's grace runs (holder_stopped), each under the store's
//	            Genesis; the driver is an Owner's consented, not read_only device, and the destination a device the
//	            store admits standing and unpaired
//	once        a move already recorded and not done is answered again rather than recorded twice
//	            (storageMoveProposeOnce): the same reason, whole or merge, source and destinations
//
// Each names what its source holds of every repo, counted as it is recorded, which the bar shows before anyone starts
// it. A host that runs no evs client counts nothing. A join leaves out the vault its app made by itself and nobody has
// put anything in: the store joined has the member's own, and there is nothing to ask the person about.
//
// A whole move into a store a device holds has no run (storage_migrate_whole.go), so these record the bar's moves and
// the wizard's choices. A merge runs through the engine's merge provider (storage_migrate_scoped_merge.go), with the island the
// device left reopened as its source (storage_component_source.go).
//
// A store move recorded on its holder is not run there: the device that takes the store runs the one it proposes to
// itself as the log names it (storage_migrate_whole_across.go).
//
// A removal is recorded and run on the device that keeps the store (storage_migrate_keep.go), and each other device then
// begins an island of its own (storage_leave.go).
//
// Incomplete: a lost holder's move, which is the recovery's (storage_recover.go).

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The act needs the network store this device holds and uses.
	ErrStorageMoveNotHeld = errors.New("storage: this device does not hold the network store")
	// The store's verified state does not admit the named destination standing and unpaired.
	ErrStorageMoveDestination = errors.New("storage: the store does not admit that destination")
	// This device's island has a log that is not read again yet, so what it holds is not known.
	errStorageIslandUnread = errors.New("storage: this device's own log is not read yet")
)

// What a store move names (ProposeStoreMove).
type StorageMoveParams struct {
	// store_moved, store_removed or holder_stopped.
	Reason SidecarMigrationReason `json:"reason"`
	// The destination's holder: another indexer, whose network store the store becomes, or one device, whose island it
	// becomes.
	HolderId Id `json:"holder_id"`
	// network for another indexer, island for one device.
	Mode StorageMode `json:"mode"`
}

// Proposals run one at a time in the process, so two callers never record one move twice.
var storageMoveProposeLock sync.Mutex

// The designating island's whole move, or what the plan asks for (storage_migrate_upgrade.go), as this device's state stands:
// recorded pending, or the one already recorded; nil with no error where none is due (the file header's designated
// row). Called at each limits answer.
func (self *Sidecar) ProposeStorageMoves(ctx context.Context) (*SidecarMigration, error) {
	identity := self.currentIdentity()
	engine := self.StorageMigrations()
	if identity == nil || engine == nil {
		return nil, nil
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		// no verified state yet: nothing is known to be due
		return nil, nil
	}
	inUse, initialized := self.storageJoinInUse()
	if initialized {
		if err := engine.followMergeDestinations(inUse); err != nil {
			return nil, err
		}
		if err := self.returnJoinedMerge(ctx, engine, identity.SidecarId, inUse); err != nil {
			return nil, err
		}
	}
	if taken, err := self.proposeStoreTake(ctx, engine, identity, inUse, initialized, state); taken != nil || err != nil {
		return taken, err
	}
	record, err := self.storageStateRecord()
	if err != nil {
		return nil, err
	}
	given := record.IslandGiven || initialized && self.storageGivesIsland(state, inUse, identity.SidecarId)
	if given {
		if err := engine.withdrawIslandMoves(identity.SidecarId); err != nil {
			return nil, err
		}
	}
	proposal := storageMoveDesignatedProposal(identity.SidecarId, inUse, initialized, state)
	if given || proposal == nil || storageRefHosted(self.currentStoreRef()) {
		return self.proposeTierMove(ctx, engine, identity, inUse, initialized, state)
	}
	repos, err := storageMigrationReposFrom(state, identity.SidecarId, self.clock.Now())
	if err != nil {
		return nil, err
	}
	if storageMoveCarriesNothing(ctx, repos, self.storageMoveSource()) && !self.recordWroteTo(repos) {
		return nil, nil
	}
	proposal.Repos, proposal.Count = repos, self.EvsClient() != nil
	return storageMoveProposeOnce(ctx, engine, proposal, true)
}

// Names inUse as the destination of each merge into its log that names the place the store had before (the file header's
// follow row): the log and every repo went there whole, so what was merged and what the person answered stands. A merge
// with a repo part done stays as it is.
func (self *StorageMigrationEngine) followMergeDestinations(inUse StorageStoreRef) error {
	migrations, err := self.List()
	if err != nil {
		return err
	}
	for _, listed := range migrations {
		if !storageMergeFollows(listed, inUse) {
			continue
		}
		release, err := self.claimRun(listed.MigrationId)
		if err != nil {
			// it runs now: looked at again at the next limits answer
			continue
		}
		err = func() error {
			defer release()
			migration, err := self.Get(listed.MigrationId)
			if err != nil || !storageMergeFollows(migration, inUse) {
				return err
			}
			migration.Destinations = []StorageStoreRef{inUse.clone()}
			if migration.Destination != nil {
				destination := inUse.clone()
				migration.Destination = &destination
			}
			return self.save(migration)
		}()
		if err != nil {
			return err
		}
	}
	return nil
}

// Whether migration, a merge not under way, names inUse's log at another place than inUse, with no repo part done. A later
// device's into our servers has its own way back (returnJoinedMerge).
func storageMergeFollows(migration *SidecarMigration, inUse StorageStoreRef) bool {
	if migration.Whole || migration.Second != nil || migration.State == SidecarMigrationDone || migration.State == SidecarMigrationRunning ||
		len(inUse.GenesisSha256) != sha256.Size || len(migration.Destinations) != 1 {
		return false
	}
	destination := migration.Destinations[0]
	if !bytes.Equal(destination.GenesisSha256, inUse.GenesisSha256) || bytes.Equal(migration.Source.GenesisSha256, inUse.GenesisSha256) ||
		storageMoveSameRef(destination, inUse) || storageMigrateCheckHolders(migration.Source, inUse) != nil {
		return false
	}
	return !slices.ContainsFunc(migration.Repos, func(repo *SidecarMigrationRepo) bool {
		return repo.Step != SidecarMigrationStepNone && repo.Step != SidecarMigrationStepFreed && repo.Step != SidecarMigrationStepSkipped
	})
}

// The designated row's proposal: this device's island in use, its verified log the island's, designating another
// device the store indexer. Nil where it does not hold.
func storageMoveDesignatedProposal(thisId Id, inUse StorageStoreRef, initialized bool, state *ConfigState) *StorageMigrationProposal {
	if state == nil || !initialized || inUse.Mode != StorageModeIsland || inUse.HolderId == nil || *inUse.HolderId != thisId ||
		!storageJoinStateOf(state, inUse) {
		return nil
	}
	indexer, ok := state.StoreIndexer()
	if !ok || indexer.SidecarId == (Id{}) || indexer.SidecarId == thisId {
		return nil
	}
	genesis := bytes.Clone(state.genesisChain[:])
	source := inUse.clone()
	source.GenesisSha256 = genesis
	holderId := indexer.SidecarId
	return &StorageMigrationProposal{
		Reason: SidecarMigrationDesignated,
		Source: source,
		Destinations: []StorageStoreRef{{
			Mode: StorageModeNetwork, HolderId: &holderId, GenesisSha256: bytes.Clone(genesis),
		}},
	}
}

// The join row's proposal for the store this device's join completes into: its own island in use, under islandGenesis,
// merging into a store of another Genesis: the network's at another holder, the hosted one another store moved up to
// before (an upgrade's), or the one an export brought back to this device (storage_restore.go). Nil where it does not
// hold: the island's own store (the designating device's, which moves whole), another device's store in use, or a Genesis
// unknown.
func storageMoveIslandMergeProposal(thisId Id, inUse StorageStoreRef, initialized bool, islandGenesis []byte, destination StorageStoreRef) *StorageMigrationProposal {
	holderId, hosted := storageMigrateHolder(destination), storageRefHosted(destination)
	if !initialized || inUse.Mode != StorageModeIsland || inUse.HolderId == nil || *inUse.HolderId != thisId ||
		len(islandGenesis) != sha256.Size || len(destination.GenesisSha256) != sha256.Size || bytes.Equal(islandGenesis, destination.GenesisSha256) ||
		!hosted && (holderId == (Id{}) || (holderId == thisId) != (destination.Mode == StorageModeIsland)) {
		return nil
	}
	reason := SidecarMigrationDesignated
	if hosted {
		reason = SidecarMigrationUpgrade
	}
	source := inUse.clone()
	source.GenesisSha256 = bytes.Clone(islandGenesis)
	return &StorageMigrationProposal{Reason: reason, Source: source, Destinations: []StorageStoreRef{destination.clone()}}
}

// Records this device's island's merge into the store destination names, which its join, or an export's return, is
// completing (the file header's join row). Nothing is recorded where nothing is due: no engine (no storage on this
// Sidecar), no island of this device's in use or one that never had a log, the island's own store, or an island with no
// repos but a vault that holds nothing and the listeners' list. An island that holds no repo but vaults may hold nothing
// at all: its merge is returned for proposeClosedIslandMerge. errStorageIslandUnread until the island's log verifies.
func (self *Sidecar) proposeIslandMerge(ctx context.Context, destination StorageStoreRef) (*StorageMigrationProposal, error) {
	identity := self.currentIdentity()
	engine := self.StorageMigrations()
	if identity == nil {
		return nil, nil
	}
	if !engine.bringsIslands() {
		return self.storageJoinLeaves(ctx, destination.GenesisSha256)
	}
	islandGenesis, state := self.storageJoinOwnStore()
	if state == nil {
		if self.storageIslandUnread(destination) {
			return nil, errStorageIslandUnread
		}
		return nil, nil
	}
	inUse, initialized := self.storageJoinInUse()
	proposal := storageMoveIslandMergeProposal(identity.SidecarId, inUse, initialized, islandGenesis, destination)
	if proposal == nil {
		return nil, nil
	}
	repos, err := storageMigrationReposFrom(state, identity.SidecarId, self.clock.Now())
	if err != nil {
		return nil, err
	}
	proposal.Repos = repos
	if record, err := self.storageStateRecord(); err == nil && record.StoreRestored != nil && bytes.Equal(record.StoreRestored.GenesisSha256, destination.GenesisSha256) {
		proposal.DestinationExportMillis = record.StoreRestored.ExportTimeMs
	}
	if storageMoveVaultsAlone(repos) {
		return proposal, nil
	}
	// counted while this device still reads its island: once joined it no longer does
	proposal.Count, proposal.LeaveEmptyVaults = self.EvsClient() != nil, true
	_, err = storageMoveProposeOnce(ctx, engine, proposal, false)
	return nil, err
}

// Records merge, an island's that held vaults alone, by what the island holds now that this device's clients of it are
// retired: a vault's first entry, or a repo made, while the device joined is moved, as is an entry this device signed
// and hasn't pushed, and an island nothing was written to records no move. Where the island doesn't answer, what it was known to hold is moved.
func (self *Sidecar) proposeClosedIslandMerge(ctx context.Context, merge *StorageMigrationProposal) error {
	identity := self.currentIdentity()
	engine := self.StorageMigrations()
	if identity == nil {
		return nil
	}
	read := self.storageJoin().islandRepos
	if read == nil {
		read = self.closedIslandRepos
	}
	testHookBarrier("storage.join.closed", "")
	if !engine.bringsIslands() {
		// nothing brings its content over: a device whose store holds any goes back to it (storage_join_keep.go)
		if self.islandHoldsSomething(ctx, merge.Source, identity.SidecarId) {
			return errStorageJoinKeepsOwn
		}
		return nil
	}
	repos, empty, err := read(ctx, merge.Source, identity.SidecarId)
	switch {
	case err != nil:
		self.log.Warningf("[storage]the island this device leaves did not say what it holds: %s", err)
	case empty && !self.recordWroteTo(repos):
		return nil
	default:
		merge.Repos = repos
	}
	if len(merge.Repos) == 0 {
		return nil
	}
	_, err = storageMoveProposeOnce(ctx, engine, merge, false)
	return err
}

// The repos the island source holds now, through clients of its own, and whether nothing was written to any.
func (self *Sidecar) closedIslandRepos(ctx context.Context, source StorageStoreRef, sidecarId Id) ([]*SidecarMigrationRepo, bool, error) {
	island, err := self.OpenStorageMigrationStore(ctx, source)
	if err != nil {
		return nil, false, err
	}
	defer island.Close()
	state, err := island.Refresh(ctx)
	if err != nil {
		return nil, false, err
	}
	repos, err := storageMigrationReposFrom(state, sidecarId, self.clock.Now())
	if err != nil {
		return nil, false, err
	}
	if !self.StorageMigrations().bringsIslands() {
		return repos, storageMoveNothingWritten(ctx, repos, island.Evs), nil
	}
	return repos, storageMoveCarriesNothing(ctx, repos, island.Evs), nil
}

// The client of the store this device uses, nil before its config stands: the member replica's, or the one its record
// is bound to.
func (self *Sidecar) storageMoveSource() *EvsClient {
	if replica := self.MemberReplica(); replica != nil {
		return replica.Evs()
	}
	record, err := self.Record()
	if err != nil {
		return nil
	}
	if streams, ok := record.writer.boundStreams().(*RecordEvsStreams); ok {
		return streams.client
	}
	return nil
}

// Whether this device's record signed an entry for one of repos, which may still wait here for its push. A record that
// can't be read counts as one that did. A retired client's record takes no entry for them any more.
func (self *Sidecar) recordWroteTo(repos []*SidecarMigrationRepo) bool {
	record, err := self.Record()
	if err != nil {
		return true
	}
	writer := record.writer
	writer.sealLock.Lock()
	defer writer.sealLock.Unlock()
	return slices.ContainsFunc(repos, func(repo *SidecarMigrationRepo) bool {
		head, err := writer.chain.Head(repo.RepoId)
		return err != nil || head.Seq != 0
	})
}

// Whether every repo to move is a vault.
func storageMoveVaultsAlone(repos []*SidecarMigrationRepo) bool {
	return !slices.ContainsFunc(repos, func(repo *SidecarMigrationRepo) bool { return !repo.Vault })
}

// Whether the island's repos are none but vaults nothing was written to: a device makes its member's vault before
// anybody wrote (record_vault_member.go), and a bar for that alone would move nothing. A vault whose refs source does
// not answer is moved.
func storageMoveCarriesNothing(ctx context.Context, repos []*SidecarMigrationRepo, source *EvsClient) bool {
	return storageMoveVaultsAlone(repos) && storageMoveNothingWritten(ctx, repos, source)
}

// Whether no repo of repos has a ref: no file, version, note, session or mail was ever saved there. A source that doesn't
// answer for one says nothing of it, so something may be there.
func storageMoveNothingWritten(ctx context.Context, repos []*SidecarMigrationRepo, source *EvsClient) bool {
	if source == nil && 0 < len(repos) {
		return false
	}
	for _, repo := range repos {
		listing, err := source.Repo(repo.RepoId).ListRefs(ctx, nil)
		if err != nil || !listing.All || 0 < len(listing.Refs) {
			return false
		}
	}
	return true
}

// Whether this device keeps an island whose log it trusted before and that destination does not continue.
func (self *Sidecar) storageIslandUnread(destination StorageStoreRef) bool {
	component := self.storageComponent()
	if component == nil || !component.holdsStores() || !self.storageJoinHoldsIsland() {
		return false
	}
	if inUse, _ := self.storageJoinInUse(); bytes.Equal(inUse.GenesisSha256, destination.GenesisSha256) && len(inUse.GenesisSha256) != 0 {
		return false
	}
	anchor, err := self.Anchor()
	return err == nil && anchor != nil && len(anchor.GenesisSha256) == sha256.Size && !bytes.Equal(anchor.GenesisSha256, destination.GenesisSha256)
}

// The person's store move on this device, which holds the network store and drives its own move (the file header's
// move row): this device must be an Owner's consented, not read_only device. ErrStorageRefused for an act no person
// confirmed.
func (self *Sidecar) ProposeStoreMove(ctx context.Context, params *StorageMoveParams, origin SidecarActOrigin) (*SidecarMigration, error) {
	if err := storageMigrateConfirmed(origin); err != nil {
		return nil, err
	}
	identity := self.currentIdentity()
	if identity == nil {
		return nil, ErrStorageRefused
	}
	return self.proposeStoreMove(ctx, params, identity.SidecarId, identity.IdentityPublicKey)
}

// A store move driven by the device driverId under driverKey, this device or an admitted driver over the route
// (storage_migrate_remote.go), whose standing is judged here in the store's verified state.
func (self *Sidecar) proposeStoreMove(ctx context.Context, params *StorageMoveParams, driverId Id, driverKey []byte) (*SidecarMigration, error) {
	if params == nil {
		return nil, fmt.Errorf("%w: a store move names its reason and destination", errInvalidSettings)
	}
	switch {
	case params.Reason == SidecarMigrationStoreMoved && params.Mode == StorageModeNetwork,
		params.Reason == SidecarMigrationStoreRemoved && params.Mode == StorageModeIsland,
		params.Reason == SidecarMigrationHolderStopped && (params.Mode == StorageModeNetwork || params.Mode == StorageModeIsland):
	default:
		return nil, fmt.Errorf("%w: not a store move's reason and destination", errInvalidSettings)
	}
	identity := self.currentIdentity()
	engine := self.StorageMigrations()
	if identity == nil || engine == nil {
		return nil, ErrStorageStoreUnreachable
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return nil, err
	}
	inUse, initialized := self.storageJoinInUse()
	if !initialized || inUse.Mode != StorageModeNetwork || inUse.HolderId == nil || *inUse.HolderId != identity.SidecarId ||
		!storageJoinStateOf(state, inUse) {
		return nil, ErrStorageMoveNotHeld
	}
	now := self.clock.Now()
	if !storageMigrateDriverStanding(state, driverId, driverKey, now) {
		return nil, ErrStorageRefused
	}
	if !storageMoveDestinationStanding(state, params.HolderId, identity.SidecarId, now) {
		return nil, ErrStorageMoveDestination
	}
	genesis := bytes.Clone(state.genesisChain[:])
	source := inUse.clone()
	source.GenesisSha256 = genesis
	holderId := params.HolderId
	repos, err := storageMigrationReposFrom(state, identity.SidecarId, now)
	if err != nil {
		return nil, err
	}
	return storageMoveProposeOnce(ctx, engine, &StorageMigrationProposal{
		Reason: params.Reason,
		Source: source,
		Destinations: []StorageStoreRef{{
			Mode: params.Mode, HolderId: &holderId, GenesisSha256: bytes.Clone(genesis),
		}},
		Repos: repos,
		Count: self.EvsClient() != nil,
	}, true)
}

// Whether state admits holderId, another device than this one, standing, unpaired and unsuspended: a store move's
// destination, which the move's designation or retire then names.
func storageMoveDestinationStanding(state *ConfigState, holderId Id, thisId Id, now time.Time) bool {
	if holderId == (Id{}) || holderId == thisId {
		return false
	}
	row, standing := state.standingSidecar(holderId, max(state.timeMs, now.UnixMilli()))
	return standing && !configRowPaired(row) && !state.Suspended(holderId)
}

// Whether state admits sidecarId under identityKey as an Owner's consented, not read_only device, standing,
// unpaired and unsuspended: the device a wizard runs on (§11.13.1's driver row; §8.5's consented).
func storageMigrateDriverStanding(state *ConfigState, sidecarId Id, identityKey []byte, now time.Time) bool {
	if state == nil || sidecarId == (Id{}) || len(identityKey) == 0 {
		return false
	}
	timeMs := max(state.timeMs, now.UnixMilli())
	_, owner := state.anyMemberDevice([]ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: sidecarId}}, timeMs, func(_ Id, _ Id, role bridge.MemberRole) bool {
		return role == bridge.MemberRole_MEMBER_ROLE_OWNER
	})
	if !owner || state.Suspended(sidecarId) || !state.IdentityKeyMatches(sidecarId, identityKey) {
		return false
	}
	acl, err := state.Acl()
	return err == nil && acl.Consented(sidecarId)
}

// Records proposal, a whole move where whole says so, under a new id, unless a migration of the same reason, kind,
// source and destinations is recorded and not done, which it answers (the file header's once row).
func storageMoveProposeOnce(ctx context.Context, engine *StorageMigrationEngine, proposal *StorageMigrationProposal, whole bool) (*SidecarMigration, error) {
	storageMoveProposeLock.Lock()
	defer storageMoveProposeLock.Unlock()
	migrations, err := engine.List()
	if err != nil {
		return nil, err
	}
	for _, migration := range migrations {
		if storageMoveSameProposal(migration, proposal, whole) {
			return migration, nil
		}
	}
	proposal.MigrationId = NewId()
	if whole {
		return engine.ProposeWhole(ctx, proposal)
	}
	return engine.Propose(ctx, proposal)
}

// Whether migration, not done, is proposal's move.
func storageMoveSameProposal(migration *SidecarMigration, proposal *StorageMigrationProposal, whole bool) bool {
	if migration.State == SidecarMigrationDone || migration.Whole != whole || migration.Reason != proposal.Reason ||
		!storageMoveSameRef(migration.Source, proposal.Source) || len(migration.Destinations) != len(proposal.Destinations) {
		return false
	}
	for i, destination := range proposal.Destinations {
		if !storageMoveSameRef(migration.Destinations[i], destination) {
			return false
		}
	}
	return true
}

// Whether two refs name one store: its mode, holder and Genesis, whatever its display name.
func storageMoveSameRef(left StorageStoreRef, right StorageStoreRef) bool {
	return storageMigrationEndpointMode(left.Mode) == storageMigrationEndpointMode(right.Mode) &&
		storageMigrateHolder(left) == storageMigrateHolder(right) && bytes.Equal(left.GenesisSha256, right.GenesisSha256)
}
