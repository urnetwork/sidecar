//go:build !sidecar_http && !ios_extension

// The store removal on the device that keeps the store (storage_migrate_keep.go): its proposal, the naming its start
// signs and its last step.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A removal's refusals, before anything is recorded or signed.
const (
	storageRemovalRefusedHere = "the network's storage goes back into the own storage of a computer that runs ur daemon: ask for it on that computer"
	storageRemovalRefusedNone = "this device uses no storage that the network shares"
	storageRemovalRefusedAway = "the device that holds the network's storage does not answer: turn it on, and ask again"
	storageRemovalRefusedPlan = "Pro and Team keep their storage with URnetwork: there is no device's storage to take back"
	storageRemovalRefusedOwn  = "only an Owner's own device, confirmed as theirs, takes the network's storage back into its own"
	storageRemovalRefusedTags = "a server or an agent's sidecar uses this storage and can have none of its own: remove it from the network first"
	storageRemovalRefusedMore = "the network's rules want another Owner's or Admin's signature, or a check of the person's presence, to leave a device out of its storage, which this move cannot ask for"
)

// The removal's steps of the Sidecar held answers.
func storageMigrationRemovalOf(held func() (*Sidecar, error)) *StorageMigrationRemoval {
	return &StorageMigrationRemoval{
		Name: func(ctx context.Context, destination StorageStoreRef, naming StorageRemovalNaming, signs func(nonce []byte) error) (uint64, error) {
			sidecar, err := held()
			if err != nil {
				return 0, err
			}
			return sidecar.nameStoreRemoval(ctx, destination, naming, signs)
		},
		Keep: func(ctx context.Context, destination StorageStoreRef, naming StorageRemovalNaming) error {
			sidecar, err := held()
			if err != nil {
				return err
			}
			return sidecar.keepStoreRemoval(ctx, destination, naming)
		},
	}
}

// The standing devices the network's store leaves as it becomes keeperId's island, in id order: each member device, and
// the ephemeral ones, which end. servers says a tagged one stands, which has no member to keep an island for. A paired
// device has its own island already.
func storageRemovalDevices(state *ConfigState, keeperId Id, nowMs int64) (devices []Id, ephemerals []Id, servers bool) {
	for sidecarId := range state.sidecars {
		row, standing := state.standingSidecar(sidecarId, max(state.timeMs, nowMs))
		if !standing || sidecarId == keeperId || configRowPaired(row) {
			continue
		}
		_, member := configRowMember(row)
		switch {
		case !member:
			servers = true
		case row.GetEphemeral():
			ephemerals = append(ephemerals, sidecarId)
		default:
			devices = append(devices, sidecarId)
		}
	}
	slices.SortFunc(devices, Id.Cmp)
	slices.SortFunc(ephemerals, Id.Cmp)
	return devices, ephemerals, servers
}

// Why this device cannot take the network's store state's log is of into its own island, as a *StorageRefusalError; nil
// where it can.
func (self *Sidecar) storageRemovalRefusal(state *ConfigState, identity *SidecarIdentity) error {
	refused := func(message string) error {
		return &StorageRefusalError{Code: StorageRefusalRefused, Message: message}
	}
	component := self.storageComponent()
	if component == nil || !component.holdsStores() || component.appHost || indexerAppHostLeg() {
		return refused(storageRemovalRefusedHere)
	}
	if _, confined := component.fs.(storageIndexerVolume); confined {
		return refused(storageRemovalRefusedHere)
	}
	if limits, known := self.StorageLimits(); !known || storageLimitsStoreTier(limits) != storageTierCommunity {
		return refused(storageRemovalRefusedPlan)
	}
	now := self.clock.Now()
	if !storageMigrateDriverStanding(state, identity.SidecarId, identity.IdentityPublicKey, now) {
		return refused(storageRemovalRefusedOwn)
	}
	devices, ephemerals, servers := storageRemovalDevices(state, identity.SidecarId, now.UnixMilli())
	if servers {
		return refused(storageRemovalRefusedTags)
	}
	signers := []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: identity.SidecarId}}
	for _, sidecarId := range slices.Concat(devices, ephemerals) {
		admission := configRowAdmission(sidecarId, state.sidecars[sidecarId])
		presence := state.PresenceRequired(deviceRevokeStatement(identity.SidecarId, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
			&bridge.SidecarRevoke{SidecarId: sidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED}))
		if presence || state.revokeSigners(signers, admission, max(state.timeMs, now.UnixMilli())) != nil {
			return refused(storageRemovalRefusedMore)
		}
	}
	return nil
}

// The devices a removal leaves, as its review names them.
func (self *Sidecar) storageRemovalLeaves(state *ConfigState, keeperId Id) []*SidecarMigrationLeave {
	devices, _, _ := storageRemovalDevices(state, keeperId, self.clock.Now().UnixMilli())
	leaves := []*SidecarMigrationLeave{}
	for _, sidecarId := range devices {
		leaves = append(leaves, &SidecarMigrationLeave{SidecarId: sidecarId, Name: self.storageHolderConfigName(sidecarId)})
	}
	return leaves
}

// leaves, each that has no name now with the one recorded holds for it: a daemon that starts again reads the log before
// it reads any name, and a review that calls two devices "a device with no name" tells the person nothing.
func storageRemovalNamed(leaves []*SidecarMigrationLeave, recorded []*SidecarMigrationLeave) []*SidecarMigrationLeave {
	for _, leave := range leaves {
		if leave.Name != "" {
			continue
		}
		if i := slices.IndexFunc(recorded, func(each *SidecarMigrationLeave) bool { return each.SidecarId == leave.SidecarId }); 0 <= i {
			leave.Name = recorded[i].Name
		}
	}
	return leaves
}

// Records the store indexer's removal, pending (the file header's propose row): the network's store goes back into the
// island of this device, wherever it is held now. An act of the person's alone. A repeat answers the one recorded.
func (self *Sidecar) ProposeStoreRemoval(ctx context.Context, origin SidecarActOrigin) (*SidecarMigration, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActRefused
	}
	engine, identity := self.StorageMigrations(), self.currentIdentity()
	if engine == nil || identity == nil {
		return nil, ErrStorageStoreUnreachable
	}
	follower := self.ConfigFollower()
	if follower == nil || follower.Client() == nil {
		return nil, ErrSidecarActNoAuthority
	}
	// the store is counted at its holder, which a device that did not need it lately may still take for away
	if err := self.RetryStoreHolder(ctx); err != nil {
		if _, away := EvsHolderOfflineOf(err); away {
			return nil, &StorageRefusalError{Code: StorageRefusalRefused, Message: storageRemovalRefusedAway}
		}
		return nil, err
	}
	// judged on the newest entry the log's holder answers; one that does not is asked again as the move starts
	if err := follower.Client().CatchUp(ctx); err != nil && ctx.Err() != nil {
		return nil, err
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return nil, err
	}
	if err := self.storageRemovalRefusal(state, identity); err != nil {
		return nil, err
	}
	inUse, initialized := self.storageJoinInUse()
	indexer, designated := state.StoreIndexer()
	if !initialized || !designated || inUse.Mode != StorageModeNetwork || inUse.HolderId == nil || len(inUse.GenesisSha256) == 0 ||
		!storageJoinStateOf(state, inUse) {
		return nil, &StorageRefusalError{Code: StorageRefusalRefused, Message: storageRemovalRefusedNone}
	}
	if record, err := self.storageStateRecord(); err != nil {
		return nil, err
	} else if record.StoreMoveOpen {
		return nil, ErrStorageMoveOpen
	}
	keeperId := identity.SidecarId
	source := inUse.clone()
	source.GenesisSha256 = bytes.Clone(state.genesisChain[:])
	source.Name = self.storageHolderConfigName(*inUse.HolderId)
	proposal := &StorageMigrationProposal{
		Reason: SidecarMigrationStoreRemoved, Source: source,
		Destinations: []StorageStoreRef{{
			Mode: StorageModeIsland, HolderId: &keeperId, Name: self.storageHolderConfigName(keeperId), GenesisSha256: bytes.Clone(state.genesisChain[:]),
		}},
		Repos: []*SidecarMigrationRepo{}, StoreProposedAt: indexer.At, StoreProposedThrough: state.n, Leaves: self.storageRemovalLeaves(state, keeperId),
	}
	if *inUse.HolderId != keeperId {
		if proposal.Repos, err = self.storageWholeReposOf(state, keeperId); err != nil {
			return nil, err
		}
		proposal.Count = self.EvsClient() != nil
	}
	migration, err := self.recordStoreRemoval(ctx, engine, identity, inUse, state, proposal)
	if _, away := EvsHolderOfflineOf(err); away {
		return nil, &StorageRefusalError{Code: StorageRefusalRefused, Message: storageRemovalRefusedAway}
	}
	if err != nil {
		return nil, err
	}
	// an ordinary move here that no one started gives way to it (proposeStoreTake)
	self.offerStoreTake(ctx)
	self.StorageChanged()
	return migration, nil
}

// Records proposal, a removal under state, or answers the one recorded that stands under it. One that a naming since took
// back goes first: this device may read that naming only now, and asking for the removal again would answer the old record,
// which the next look takes away, so that the person had asked and nothing stood.
func (self *Sidecar) recordStoreRemoval(ctx context.Context, engine *StorageMigrationEngine, identity *SidecarIdentity, inUse StorageStoreRef, state *ConfigState, proposal *StorageMigrationProposal) (*SidecarMigration, error) {
	if _, err := self.standingStoreRemoval(engine, identity, inUse, state); err != nil {
		return nil, err
	}
	return storageMoveProposeOnce(ctx, engine, proposal, true)
}

// The removal recorded here that still stands, nil for none (the file header's give up row): one no one started goes
// with the designation it was proposed under, whichever device the next one names, and one whose start began to name
// this device goes on as an ordinary move once a person names the device again, whether it moves by then or waits to be
// started once more.
func (self *Sidecar) standingStoreRemoval(engine *StorageMigrationEngine, identity *SidecarIdentity, inUse StorageStoreRef, state *ConfigState) (*SidecarMigration, error) {
	recorded, err := engine.List()
	if err != nil {
		return nil, err
	}
	var standing *SidecarMigration
	for _, migration := range recorded {
		if !migration.removesStore() || migration.State == SidecarMigrationDone || len(migration.Destinations) != 1 ||
			storageMigrateHolder(migration.Destinations[0]) != identity.SidecarId {
			continue
		}
		if state == nil || !storageJoinStateOf(state, migration.Source) {
			// nothing is known of the log it is of
			return migration, nil
		}
		indexer, named := state.StoreIndexer()
		here := named && indexer.SidecarId == identity.SidecarId
		if here && migration.namedAgain(indexer) {
			if running, err := engine.giveUpRemoval(migration.MigrationId); err != nil {
				return nil, err
			} else if running {
				// the run itself gives it up at its last step, and no second move of the store stands beside it
				standing = migration
			}
			continue
		}
		if migration.Destination != nil {
			standing = migration
			continue
		}
		// a naming counts from its first half on, while the one before it still is the store indexer: the start would be
		// refused for as long as that half stands, and asking for the removal again answers this same record
		naming := migration.storeNaming()
		designated := migration.StoreProposedAt < indexer.At && !(here && naming.stands(indexer)) || naming.namedSince(state)
		if !named || designated || inUse.Mode != StorageModeNetwork || storageMigrateHolder(inUse) != storageMigrateHolder(migration.Source) {
			if err := engine.withdrawMigration(migration); err != nil {
				return nil, err
			}
			continue
		}
		standing = migration
		if leaves := storageRemovalNamed(self.storageRemovalLeaves(state, identity.SidecarId), migration.Leaves); !slices.EqualFunc(leaves, migration.Leaves, func(a *SidecarMigrationLeave, b *SidecarMigrationLeave) bool {
			return *a == *b
		}) {
			if _, err := engine.refreshRemoval(migration.MigrationId, leaves); err != nil {
				return nil, err
			}
		}
	}
	return standing, nil
}

// Has a pending removal name the devices it leaves now, for the person who has not started it.
func (self *StorageMigrationEngine) refreshRemoval(migrationId Id, leaves []*SidecarMigrationLeave) (bool, error) {
	return self.changeRemoval(migrationId, func(migration *SidecarMigration) bool {
		migration.Leaves = leaves
		return migration.State == SidecarMigrationPending
	})
}

// Has a started removal given up go on as an ordinary move to this device; one that moves nothing has ended.
func (self *StorageMigrationEngine) giveUpRemoval(migrationId Id) (bool, error) {
	return self.changeRemoval(migrationId, func(migration *SidecarMigration) bool {
		if migration.removesStoreHere() {
			migration.State, migration.Error = SidecarMigrationDone, ""
		}
		migration.becomeMove()
		return true
	})
}

// Saves what change makes of a removal no run has claimed, where it says so, and answers whether one has.
func (self *StorageMigrationEngine) changeRemoval(migrationId Id, change func(migration *SidecarMigration) bool) (bool, error) {
	release, err := self.claimRun(migrationId)
	if err != nil {
		// it runs now, and its own last step reads the log
		return true, nil
	}
	defer release()
	migration, err := self.Get(migrationId)
	if err != nil || !migration.removesStore() || migration.State == SidecarMigrationDone || !change(migration) {
		return false, err
	}
	return false, self.save(migration)
}

// The client by which this device follows the network's log, for a step of a move. A follower that doesn't stand yet, as on
// a device that has just started and still reads the log, is waited for as a store that doesn't answer is: a move that the
// restart cut off goes on by itself once it stands, and no act of a person's is missing.
func (self *Sidecar) storageMoveFollows() (*ConfigClient, error) {
	if follower := self.ConfigFollower(); follower != nil {
		if client := follower.Client(); client != nil {
			return client, nil
		}
	}
	return nil, fmt.Errorf("%w: this device does not follow the network's log yet", errStorageMigrateRetryPending)
}

// This device's follower, its client caught up with the log's holder, and the state it verified there.
func (self *Sidecar) storageRemovalState(ctx context.Context, destination StorageStoreRef) (*SidecarIdentity, *ConfigState, error) {
	identity := self.currentIdentity()
	if identity == nil || storageMigrateHolder(destination) != identity.SidecarId {
		return nil, nil, errStorageWholeNotHolder
	}
	client, err := self.storageMoveFollows()
	if err != nil {
		return nil, nil, err
	}
	if err := client.CatchUp(ctx); err != nil {
		return nil, nil, errors.Join(errStorageMigrateRetryPending, err)
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return nil, nil, errors.Join(errStorageMigrateRetryPending, err)
	}
	if !storageJoinStateOf(state, destination) {
		return nil, nil, errors.Join(errStorageMigrateRetryPending, ErrStorageStoreUnreachable)
	}
	return identity, state, nil
}

// StorageMigrationRemoval's Name. What this device signed and the log has not taken yet goes first: a naming of the
// removal's own, which is not signed twice, or a person's since, which gives the removal up.
func (self *Sidecar) nameStoreRemoval(ctx context.Context, destination StorageStoreRef, naming StorageRemovalNaming, signs func(nonce []byte) error) (uint64, error) {
	if err := self.settleStoreNaming(ctx); err != nil {
		return 0, errors.Join(errStorageMigrateRetryPending, err)
	}
	identity, state, err := self.storageRemovalState(ctx, destination)
	if err != nil {
		return 0, err
	}
	if err := self.storageRemovalRefusal(state, identity); err != nil {
		return 0, fmt.Errorf("%w: %w", ErrStorageMigrationIncomplete, err)
	}
	if at, err := naming.at(state, identity.SidecarId); err != nil || at != 0 {
		return at, err
	}
	if err := self.designateStoreHolder(ctx, &IndexerDesignation{signs: func(nonce []byte) error {
		naming.Nonce = bytes.Clone(nonce)
		return signs(nonce)
	}}, nil); err != nil {
		if errors.Is(err, ErrSidecarActPending) {
			return 0, errors.Join(errStorageMigrateRetryPending, err)
		}
		return 0, err
	}
	if _, state, err = self.storageRemovalState(ctx, destination); err != nil {
		return 0, err
	}
	at, err := naming.at(state, identity.SidecarId)
	if err == nil && at == 0 {
		err = errStorageWholeNotNamed
	}
	return at, err
}

// StorageMigrationRemoval's Keep (the file header's keep row). Each round reads the log and signs what it still lacks,
// so a run that a kill or a lost answer cut off goes on from there.
func (self *Sidecar) keepStoreRemoval(ctx context.Context, destination StorageStoreRef, naming StorageRemovalNaming) error {
	if err := self.settleStoreNaming(ctx); err != nil {
		return err
	}
	// a naming from here on would land behind what the rounds go by: its person is refused, and told
	if component := self.storageComponent(); component != nil {
		if service := component.Service(); service != nil {
			defer service.holdStoreNamings()()
		}
	}
	for {
		identity, state, err := self.storageRemovalState(ctx, destination)
		if err != nil {
			return err
		}
		devices, ephemerals, _ := storageRemovalDevices(state, identity.SidecarId, self.clock.Now().UnixMilli())
		indexer, named := state.StoreIndexer()
		if !named && len(devices) == 0 {
			return self.takeOwnIsland(destination)
		}
		if !named {
			return errStorageWholeNotNamed
		}
		if indexer.SidecarId != identity.SidecarId || indexer.At != naming.NamedAt || naming.namedSince(state) {
			return errStorageRemovalGivenUp
		}
		if err := self.storageRemovalRefusal(state, identity); err != nil {
			return err
		}
		if 0 < len(devices)+len(ephemerals) {
			err = self.leaveStoreDevices(ctx, devices, ephemerals)
		} else {
			err = self.retireStoreIndexer(ctx, state, identity)
		}
		if err != nil {
			return err
		}
	}
}

// Puts what this device signed and the log has not taken yet into the log, ahead of the removal's naming and of its last
// step: the person may have named this device again, while the store's log was stopped for the move, say, which gives the
// removal up and which only the log tells. An error while a
// naming of a store indexer still waits; anything else that waits holds the step up no more than it did.
func (self *Sidecar) settleStoreNaming(ctx context.Context) error {
	postErr := self.PostPendingStatements(ctx)
	if postErr == nil {
		return nil
	}
	pendings, err := self.pendingStatements()
	if err != nil {
		return err
	}
	if slices.ContainsFunc(pendings, (*sidecarPendingStatement).namesStore) {
		return postErr
	}
	return nil
}

// Leaves devices on islands of their own and ends ephemerals, in one act, and commits what their removal asks of this
// device's keys.
func (self *Sidecar) leaveStoreDevices(ctx context.Context, devices []Id, ephemerals []Id) error {
	act, err := self.newAct(SidecarActConfirmed)
	if err != nil {
		return err
	}
	leaving := slices.Concat(devices, ephemerals)
	for i, sidecarId := range leaving {
		reason := bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED
		if len(devices) <= i {
			reason = bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REAPED
		}
		if err := act.Add(bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{SidecarId: sidecarId.Bytes(), Reason: reason}); err != nil {
			return err
		}
	}
	pins, err := act.Run(ctx, nil)
	for i, pin := range pins {
		if pin != nil {
			self.runRevokeEffects(ctx, leaving[i], pin)
		}
	}
	return err
}

// Retires this device's designation as the store indexer, keeping the services it runs for the network, after every other
// store designation that still stands behind it, an older word, which would hold the store from then on.
func (self *Sidecar) retireStoreIndexer(ctx context.Context, state *ConfigState, identity *SidecarIdentity) error {
	services, err := self.indexerStandingServices(state, identity.SidecarId, protocol.IndexerScope_INDEXER_SCOPE_NETWORK)
	if err != nil {
		return err
	}
	act, err := self.newAct(SidecarActConfirmed)
	if err != nil {
		return err
	}
	ends, err := self.indexerStoreEnds(state, identity.SidecarId)
	if err != nil {
		return err
	}
	designation := &protocol.IndexerSet{SidecarId: identity.SidecarId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Retire: len(services) == 0}
	for _, end := range append(ends, &indexerStoreEnd{statement: designation, services: services}) {
		if len(end.services) == 0 {
			err = act.Add(bridge.SignedType_SIGNED_INDEXER_SET, end.statement)
		} else {
			follower := self.ConfigFollower()
			if follower == nil {
				return errConfigIndexerNoKey
			}
			repoKey, keyErr := follower.CurrentConfigKey(ctx)
			if keyErr != nil {
				return fmt.Errorf("%w: %w", errConfigIndexerNoKey, keyErr)
			}
			err = act.addIndexerDesignation(end.statement, end.services, repoKey)
		}
		if err != nil {
			return err
		}
	}
	pins, err := act.Run(ctx, nil)
	if err != nil {
		return err
	}
	if designation.Retire {
		self.endRetiredEnclaveKeeping(ctx, pins, designation.Scope)
	}
	return nil
}

// This device's clients use the store it holds as its island, which its log names no store indexer for any more. The
// store stands where it did: only its service opens again, as an island's.
func (self *Sidecar) takeOwnIsland(destination StorageStoreRef) error {
	island := destination.clone()
	island.Mode = StorageModeIsland
	if err := func() error {
		tracker := self.storeTracker()
		tracker.notifyLock.Lock()
		defer tracker.notifyLock.Unlock()
		inUse, atCurrent, err := tracker.moveWithNotifyLock(&island, island.GenesisSha256, storageSwitchNamed, true)
		if err != nil {
			return err
		}
		if !atCurrent || inUse.Mode != StorageModeIsland {
			return ErrStorageMoveOpen
		}
		return nil
	}(); err != nil {
		return err
	}
	if err := self.updateStorageStateRecord(func(record *StorageStateRecord) { record.noteOwnIsland(*island.HolderId) }); err != nil {
		return err
	}
	if err := self.forgetStorageJoin(); err != nil {
		return err
	}
	if component := self.storageComponent(); component != nil {
		component.reconcile()
	}
	self.StorageChanged()
	self.storageJoin().signal(false)
	return nil
}

// Ends the join this device kept: the store it uses is its own.
func (self *Sidecar) forgetStorageJoin() error {
	if err := self.writeStorageJoinRecord(nil); err != nil && !errors.Is(err, ErrSidecarStoreAbsent) {
		return err
	}
	join := self.storageJoin()
	join.stateLock.Lock()
	join.joined, join.usedNetwork = nil, false
	clear(join.candidates)
	join.stateLock.Unlock()
	join.changed()
	return nil
}
