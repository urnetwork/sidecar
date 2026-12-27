//go:build !sidecar_http && !ios_extension

// The moves a store indexer's designation and a store move make (STORAGE-814 T48; §11.13.1's designate, join, move and
// bar rows; D-EVS-77, D-TEAM-36, D-TEAM-42; owner decision 816's answers 19 and 21): each recorded as a pending
// migration in the mover's engine, so the bar shows it and the wizard drives it.
//
//	designated  the designating device's island, whose own verified log designates another device the store indexer
//	            (an IndexerSet with store), moves whole to it as the network store's first migration
//	            (ProposeStorageMoves, at each limits answer): source this device's island, destination the network
//	            store at that holder under the island's Genesis, which the store continues
//	join        every other island moves in as a merge (§7.9's merge row), proposed as its device's join to the network
//	            store completes, while its island's verified log can still list its repos (proposeIslandMerge,
//	            storage_join.go's storageJoinComplete): source this device's island under its own Genesis, destination
//	            the store joined under the store's. A proposal that cannot be recorded holds the join, so no island's
//	            content is left with no bar. An island with no repo but vaults, which a device makes before anybody
//	            wrote (record_vault_member.go), is decided once this device's clients of it are retired and their
//	            writes answered: nothing written records no move, and a first save that lands during the join, or
//	            still waits here for its push, does (proposeClosedIslandMerge). While the engine has no merge to
//	            give, a device whose island holds anything doesn't join (storage_join_keep.go)
//	move        the person's act on the device holding the network store (ProposeStoreMove; the driver's route,
//	            storage_migrate_remote.go): the whole store to another indexer (store_moved), to one device's island
//	            (store_removed), or off a holder whose provider's grace runs (holder_stopped), each under the store's
//	            Genesis; the driver is an Owner's consented, not read_only device, and the destination a device the
//	            store admits standing and unpaired
//	once        a move already recorded and not done is answered again rather than recorded twice
//	            (storageMoveProposeOnce): the same reason, whole or merge, source and destinations
//
// A whole move's run fails closed (storage_migrate_whole.go), so these record the bar's moves and the wizard's
// choices; a merge runs through the engine's merge provider, which a Sidecar's own engine has none of yet
// (StorageMigrationEngineArgs.MergeAccess), so its Start fails closed too.
//
// Incomplete: the island kept open as its migration's source after the join, which the storage component closes once
// this device no longer holds the current store (storage_component.go's holds), and the indexer's second store beside
// its own island; a merge proposal lost to a restart between a join's completion and its record (the join keeps no
// island Genesis); the new designation or the retire a store move's wizard signs, which the designation refuses while
// a store indexer stands and storage.designate's retire refuses while the store is held (daemon_storage_migrate.go); a
// lost holder's move, which is the recovery's (storage_recover.go); and the removal's other devices, whose islands
// are built from their write queues (storage_migrate_removal.go is not built).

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

// The designating island's whole move, as this device's state stands: recorded pending, or the one already recorded;
// nil with no error where none is due (the file header's designated row). Called at each limits answer.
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
	proposal := storageMoveDesignatedProposal(identity.SidecarId, inUse, initialized, state)
	if proposal == nil {
		return nil, nil
	}
	repos, err := storageMigrationReposFrom(state, identity.SidecarId, self.clock.Now())
	if err != nil {
		return nil, err
	}
	if storageMoveCarriesNothing(ctx, repos, self.storageMoveSource()) && !self.recordWroteTo(repos) {
		return nil, nil
	}
	proposal.Repos = repos
	return storageMoveProposeOnce(ctx, engine, proposal, true)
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

// The join row's proposal for the store at holderId under genesisSha256 this device's join completes into: its own
// island in use, under islandGenesis, merging into a store of another Genesis. Nil where it does not hold: the island's
// own store (the designating device's, which moves whole), another device's store in use, or a Genesis unknown.
func storageMoveIslandMergeProposal(thisId Id, inUse StorageStoreRef, initialized bool, islandGenesis []byte, holderId Id, genesisSha256 []byte) *StorageMigrationProposal {
	if !initialized || inUse.Mode != StorageModeIsland || inUse.HolderId == nil || *inUse.HolderId != thisId ||
		len(islandGenesis) != sha256.Size || len(genesisSha256) != sha256.Size || bytes.Equal(islandGenesis, genesisSha256) ||
		holderId == (Id{}) || holderId == thisId {
		return nil
	}
	source := inUse.clone()
	source.GenesisSha256 = bytes.Clone(islandGenesis)
	holder := holderId
	return &StorageMigrationProposal{
		Reason: SidecarMigrationDesignated,
		Source: source,
		Destinations: []StorageStoreRef{{
			Mode: StorageModeNetwork, HolderId: &holder, GenesisSha256: bytes.Clone(genesisSha256),
		}},
	}
}

// Records this device's island's merge into the network store at holderId, under genesisSha256, which its join is
// completing (the file header's join row). Nothing is recorded where nothing is due: no engine (no storage on this
// Sidecar), no island of this device's in use or its log not verified, or the island's own store. An island that holds
// no repo but vaults may hold nothing at all: its merge is returned for proposeClosedIslandMerge.
func (self *Sidecar) proposeIslandMerge(ctx context.Context, holderId Id, genesisSha256 []byte) (*StorageMigrationProposal, error) {
	identity := self.currentIdentity()
	engine := self.StorageMigrations()
	if identity == nil {
		return nil, nil
	}
	if !engine.bringsIslands() {
		return self.storageJoinLeaves(ctx, genesisSha256)
	}
	islandGenesis, state := self.storageJoinOwnStore()
	if state == nil {
		return nil, nil
	}
	inUse, initialized := self.storageJoinInUse()
	proposal := storageMoveIslandMergeProposal(identity.SidecarId, inUse, initialized, islandGenesis, holderId, genesisSha256)
	if proposal == nil {
		return nil, nil
	}
	repos, err := storageMigrationReposFrom(state, identity.SidecarId, self.clock.Now())
	if err != nil {
		return nil, err
	}
	proposal.Repos = repos
	if storageMoveVaultsAlone(repos) {
		return proposal, nil
	}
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
