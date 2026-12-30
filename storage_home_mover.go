//go:build !sidecar_http && !ios_extension

// The storage's moves that the person chooses, over the engine (storage_home.go says what a mover is, and
// storage_home_engine.go what the engine does more for them; owner decision 1593):
//
//	home      our servers' storage into the store that this device holds from then on for the whole network. The person's
//	          yes names this device the store's holder in the network's log, so every other device follows it there by
//	          itself once our servers have let the storage go (storage_current_switch.go)
//	device    the storage that a device of the network holds, into another one. The yes names that device in the log, and
//	          the device named pulls the storage by itself, from the one that has it: it asks nobody again (takeNamed).
//	          A record here says how far that is (goOnElsewhere)
//	enclave   an enclave of the network's own administers no folder, so it can't pull one: the device that has the storage
//	          brings it there (storage_push_enclave.go). It is a place on a device that has the enclave's cloud, since the
//	          enclave restarts once on the way and a person confirms that there
//	phone     an app's or a browser's role holds the network's store too where the person chose it: it answers the other
//	          devices while its app is open (StorageStateRecord.StoreHere). No other way makes it a holder
//	taken     before the change-over a move goes back with nothing lost (Cancel). The log goes on naming the device that
//	          was chosen, which says nothing while our servers hold the storage; where another device holds it, that one is
//	          named again
//
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Gives the storage its mover for the moves a person chooses.
func init() {
	newStorageHomeMover = func(sidecar *Sidecar) StorageHomeMover { return &storageHomeMover{sidecar: sidecar} }
}

// After how long without a word from it a device counts as off, for a move that it would have to make.
const storageHomeAwayInterval = 5 * time.Minute

// Carries out the moves a person chooses, for one Sidecar.
type storageHomeMover struct {
	sidecar *Sidecar
}

var _ StorageHomeMover = (*storageHomeMover)(nil)

// This device, its store's engine and the network's log as it stands.
type storageHomeStanding struct {
	engine   *StorageMigrationEngine
	identity *SidecarIdentity
	state    *ConfigState
	inUse    StorageStoreRef
}

// nil with no error where this device holds no store, or uses none.
func (self *storageHomeMover) standing() (*storageHomeStanding, error) {
	component, identity, engine := self.sidecar.storageComponent(), self.sidecar.currentIdentity(), self.sidecar.StorageMigrations()
	if component == nil || !component.holdsStores() || identity == nil || engine == nil {
		return nil, nil
	}
	inUse, initialized := self.sidecar.storageJoinInUse()
	if !initialized {
		return nil, nil
	}
	state, err := self.sidecar.verifiedConfigState()
	if err != nil {
		return nil, errors.Join(ErrStorageMoveAway, err)
	}
	return &storageHomeStanding{engine: engine, identity: identity, state: state, inUse: inUse}, nil
}

// Whether the storage that this device uses at home goes to our servers by the log, from this device or from another one,
// until the store there is cleaned up: it goes to no other device meanwhile, and what is left of it holds nothing.
func (self *storageHomeStanding) goesUp() bool {
	return !storageRefHosted(self.inUse) && len(self.state.HostedStorageSources()) != 0
}

// What a person is shown before they choose: where the storage can go in this direction and what would move.
func (self *storageHomeMover) Look(ctx context.Context, direction StorageHomeDirection) (*StorageHomeLook, error) {
	standing, err := self.standing()
	if standing == nil || err != nil {
		return nil, err
	}
	look := &StorageHomeLook{Direction: direction}
	if standing.goesUp() {
		look.Blocked = StorageMoveBlockedBusy
		return look, nil
	}
	if direction == StorageHomeFromServers {
		if err := self.sidecar.refreshStorageLimits(ctx, self.sidecar.sidecarApi); err != nil {
			return nil, errors.Join(ErrStorageMoveAway, err)
		}
		limits, _ := self.sidecar.StorageLimits()
		if !storageRefHosted(standing.inUse) {
			return nil, nil
		}
		if destination := storageHomeRef(standing.state, standing.identity.SidecarId); (limits == nil || !limits.StorageHomeOpen) && self.sidecar.storageMovesDownTo(destination) != nil {
			look.Blocked = StorageHomeBlockedPlan
			return look, nil
		}
		look.Source = StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: bytes.Clone(standing.state.genesisChain[:])}
	} else {
		if storageRefHosted(standing.inUse) || standing.inUse.HolderId == nil {
			return nil, nil
		}
		look.Source = standing.inUse.clone()
		look.Source.GenesisSha256 = bytes.Clone(standing.state.genesisChain[:])
	}
	if !self.sidecar.storageGraceOwnerDevice() {
		look.Blocked = StorageMoveBlockedOwner
		return look, nil
	}
	if direction != StorageHomeFromServers {
		look.Places = self.places(ctx, standing)
	} else if here := self.here(standing); here != nil {
		look.Places = []*StorageHomePlace{here}
	}
	if len(look.Places) == 0 {
		look.Blocked = StorageHomeBlockedNoDevice
		return look, nil
	}
	repos, err := self.sidecar.storageWholeReposOf(standing.state, standing.identity.SidecarId)
	if err != nil {
		return nil, errors.Join(ErrStorageMoveAway, err)
	}
	if look.DeletedRepoIds, err = storageRestorableRepos(standing.state, self.sidecar.clock.Now()); err != nil {
		return nil, errors.Join(ErrStorageMoveAway, err)
	}
	if look.Repos, err = standing.engine.countRepos(ctx, look.Source, repos, true, false); err != nil {
		return nil, errors.Join(ErrStorageMoveAway, err)
	}
	for _, place := range look.Places {
		held, moverId := repos, place.sidecarId
		if place.Enclave {
			moverId = *standing.inUse.HolderId
		}
		if moverId != standing.identity.SidecarId {
			if held, err = self.sidecar.storageWholeReposOf(standing.state, moverId); err != nil {
				return nil, errors.Join(ErrStorageMoveAway, err)
			}
		}
		place.JoinsAdmins = slices.ContainsFunc(held, (*SidecarMigrationRepo).JoinsAdmins)
		place.Stays = self.sidecar.storageStays(standing.state, held)
	}
	largest := int64(0)
	for _, repo := range look.Repos {
		if repo.Stays != nil {
			repo.ObjectCount, repo.ByteCount = 0, 0
		}
		look.ByteCount += repo.ByteCount
		largest = max(largest, repo.ByteCount)
	}
	if rate := standing.engine.settings.EstimateByteRate; 0 < rate {
		look.Estimate = time.Duration(float64(look.ByteCount) / float64(rate) * float64(time.Second))
	}
	for _, place := range look.Places {
		if place.sidecarId != standing.identity.SidecarId {
			continue
		}
		// everything, and one repo's copy beside it until the source took the word for it
		if room := self.room(); 0 <= room && room < look.ByteCount+largest {
			place.NeedByteCount = look.ByteCount + largest - room
			if place.Blocked == "" {
				place.Blocked = StorageMoveBlockedRoom
			}
			if len(look.Places) == 1 {
				look.Blocked, look.NeedByteCount = place.Blocked, place.NeedByteCount
			}
		}
	}
	return look, nil
}

// A StorageFs that can say how much space its disk has before any store stands on it.
type storageFsSpace interface {
	FreeSpace() (*StorageDiskSpace, error)
}

// This device's space for a store: its disk's free bytes less what storage always leaves, -1 for not known.
func (self *storageHomeMover) room() int64 {
	state, reserve := self.sidecar.StorageStatus(), self.sidecar.storageSettings().ReserveByteCount
	diskBytes, freeBytes, capBytes := int64(0), int64(0), int64(0)
	if state.HolderThis {
		diskBytes, freeBytes = state.DiskBytes, state.FreeBytes
	}
	if component := self.sidecar.storageComponent(); component != nil && diskBytes == 0 {
		if stores, err := component.storesFs(); err == nil {
			if space, ok := stores.(storageFsSpace); ok {
				if disk, err := space.FreeSpace(); err == nil && disk != nil {
					diskBytes, freeBytes = disk.ByteCount, disk.FreeByteCount
				}
			}
		}
	}
	if record, err := self.sidecar.storageStateRecord(); err == nil {
		capBytes = record.capByteCount(self.sidecar.storageSettings())
	}
	return storageMigrateHeldRoom(0, capBytes, diskBytes, freeBytes, reserve)
}

// This device, nil where the log's rules don't let it hold the network's store.
func (self *storageHomeMover) here(standing *storageHomeStanding) *StorageHomePlace {
	thisId := standing.identity.SidecarId
	if !self.mayHold(standing, thisId) {
		return nil
	}
	return &StorageHomePlace{
		sidecarId: thisId, ClientId: standing.identity.ClientId, Name: self.sidecar.deviceNames()[thisId], This: true,
		Phone: self.sidecar.storagePhone(), Browser: sidecarSettingsLeg == sidecarLegWorker,
	}
}

// Whether a naming of the device as the network's holder would stand, by the judge that a naming has.
func (self *storageHomeMover) mayHold(standing *storageHomeStanding, sidecarId Id) bool {
	designation := &IndexerDesignation{SidecarId: sidecarId, Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Store: true, home: true}
	_, err := CheckStoreDesignation(standing.state, standing.identity.SidecarId, designation, self.sidecar.clock.Now().UnixMilli())
	return err == nil
}

// The devices that can hold the network's store instead of the one that does, by the judge of a naming, this one first
// and no enclave. When each was last heard our servers say, and a list without that is a list still.
func (self *storageHomeMover) places(ctx context.Context, standing *storageHomeStanding) []*StorageHomePlace {
	now := self.sidecar.clock.Now()
	heard := map[Id]*StorageServedDevice{}
	if api := self.sidecar.sidecarApi; api != nil {
		if served, err := api.StorageMovesWithDevices(ctx); err != nil {
			self.sidecar.log.Infof("[storage]when the network's devices were last heard was not read: %s", err)
		} else {
			for _, device := range served.Heard {
				if device != nil {
					heard[device.SidecarId] = device
				}
			}
			if served.NowMs != 0 {
				now = time.UnixMilli(served.NowMs)
			}
		}
	}
	names := self.sidecar.deviceNames()
	places := []*StorageHomePlace{}
	_, inEnclave := ConfigRowEnclaveAdmission(standing.state.SidecarRow(*standing.inUse.HolderId))
	for sidecarId, row := range standing.state.sidecars {
		if sidecarId == *standing.inUse.HolderId || !self.mayHold(standing, sidecarId) {
			continue
		}
		if sidecarId == standing.identity.SidecarId {
			here := self.here(standing)
			places = append(places, here)
			if inEnclave && !self.sidecar.StorageMoves().closed() {
				servers := *here
				servers.Servers, servers.This, servers.ClientId, servers.Name = true, false, StorageHomeServersId, ""
				places = append(places, &servers)
			}
			continue
		}
		if _, enclave := ConfigRowEnclaveAdmission(row); enclave {
			if place := self.enclavePlace(ctx, standing, sidecarId, names[sidecarId]); place != nil {
				places = append(places, place)
			}
			continue
		}
		place := &StorageHomePlace{sidecarId: sidecarId, ClientId: sidecarId, Name: names[sidecarId]}
		if device := heard[sidecarId]; device != nil {
			place.ClientId, place.Phone, place.Browser, place.HeardAt = device.ClientId, device.Phone, device.Browser, time.UnixMilli(device.HeardAtMs)
			if place.Name == "" {
				place.Name = device.DeviceName
			}
			if storageHomeAwayInterval < now.Sub(place.HeardAt) {
				place.Blocked = StorageHomeBlockedAway
			}
		}
		places = append(places, place)
	}
	rank := func(place *StorageHomePlace) int {
		switch {
		case place.This:
			return 0
		case place.Servers:
			return 1
		case place.Enclave:
			return 3
		}
		return 2
	}
	slices.SortFunc(places, func(a *StorageHomePlace, b *StorageHomePlace) int {
		if order := rank(a) - rank(b); order != 0 {
			return order
		}
		if order := strings.Compare(a.Name, b.Name); order != 0 {
			return order
		}
		return bytes.Compare(a.sidecarId.Bytes(), b.sidecarId.Bytes())
	})
	return places
}

// The network's store as holderId holds it, under the log that this device verified.
func storageHomeRef(state *ConfigState, holderId Id) StorageStoreRef {
	return StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holderId, GenesisSha256: bytes.Clone(state.genesisChain[:])}
}

// Records the person's yes to a move and the place chosen, which only a confirmed act may give.
func (self *storageHomeMover) Agree(ctx context.Context, look *StorageHomeLook, place *StorageHomePlace, origin SidecarActOrigin) (*SidecarMigration, error) {
	if err := storageMigrateConfirmed(origin); err != nil {
		return nil, err
	}
	standing, err := self.standing()
	if err != nil {
		return nil, err
	}
	if standing == nil || !storageSameStore(standing.inUse, look.Source) || standing.goesUp() {
		// it went elsewhere since the person looked, or is on its way
		return nil, ErrStorageMigrationUnknown
	}
	if place.Enclave {
		if now := self.enclavePlace(ctx, standing, place.sidecarId, place.Name); now == nil {
			return nil, ErrStorageMigrationUnknown
		} else if now.EndsMs != place.EndsMs {
			return nil, ErrStorageEnclaveEnds
		}
	}
	// the naming first: a yes that is cut off after it has changed nothing, and the next one finds the name standing
	designation := &IndexerDesignation{SidecarId: place.sidecarId, home: true}
	if indexer, named := standing.state.StoreIndexer(); !named || indexer.SidecarId != place.sidecarId {
		if err := self.sidecar.designateStoreHolder(ctx, designation, nil); err != nil && !errors.Is(err, ErrSidecarActPending) {
			return nil, err
		}
	}
	destination := storageHomeRef(standing.state, place.sidecarId)
	source := look.Source.clone()
	reason := SidecarMigrationStoreMoved
	if storageRefHosted(source) {
		reason = SidecarMigrationDowngrade
		if limits, ok := self.sidecar.StorageLimits(); ok && limits.GraceKind == StorageGraceKindLapse {
			reason = SidecarMigrationLapse
		}
		if proposed, err := storageHomeProposed(standing.engine, source); err != nil {
			return nil, err
		} else if proposed != nil {
			// the yes is to what this device wrote down as the plan ended, whatever the grace is called by now: a record beside
			// it would wait for ever
			reason = proposed.Reason
		}
	} else {
		// an island that is given away is the network's store from the naming on, at the device that had it
		source.Mode = StorageModeNetwork
	}
	if place.Enclave && self.sidecar.pushesFrom(source) {
		return self.sidecar.beginStorePush(ctx, standing.engine, standing.state, standing.inUse, place.sidecarId, place.enclaveTagId, look.Repos)
	}
	here := place.This || place.Servers
	if here {
		if err := self.sidecar.takeStoreHere(standing.state, destination); err != nil {
			return nil, err
		}
	}
	migration, err := storageMoveProposeOnce(ctx, standing.engine, &StorageMigrationProposal{
		Reason: reason, Source: source, Destinations: []StorageStoreRef{destination}, Repos: look.Repos,
	}, true)
	if err != nil || migration.State != SidecarMigrationPending {
		// recorded and begun meanwhile, as this device read its own name in the log
		return migration, err
	}
	return standing.engine.beginWhole(migration.MigrationId, place.sidecarId, func(home *SidecarMigrationHome) {
		home.Direction, home.Elsewhere, home.ThenUp = storageHomeDirectionTo(source, place.Enclave), !here, place.Servers
		if place.Enclave {
			home.Enclave = &SidecarMigrationEnclave{TagId: place.enclaveTagId, FirstId: place.sidecarId}
		}
	})
}

// The move down of source that this device recorded by itself, which nobody said yes to; nil for none.
func storageHomeProposed(engine *StorageMigrationEngine, source StorageStoreRef) (*SidecarMigration, error) {
	migrations, err := engine.List()
	if err != nil {
		return nil, err
	}
	for _, migration := range migrations {
		if migration.Whole && migration.State == SidecarMigrationPending && migration.Home == nil && storageMoveSameRef(migration.Source, source) &&
			(migration.Reason == SidecarMigrationDowngrade || migration.Reason == SidecarMigrationLapse) {
			return migration, nil
		}
	}
	return nil, nil
}

// Which way a move goes, from where the storage is and whether it goes into an enclave.
func storageHomeDirectionTo(source StorageStoreRef, enclave bool) StorageHomeDirection {
	switch {
	case enclave:
		return StorageHomeToEnclave
	case storageRefHosted(source):
		return StorageHomeFromServers
	}
	return StorageHomeToDevice
}

// Opens the store that the network's storage arrives in, recorded first so that a restart opens the same one.
func (self *Sidecar) takeStoreHere(state *ConfigState, destination StorageStoreRef) error {
	component, identity := self.storageComponent(), self.currentIdentity()
	if component == nil || identity == nil {
		return ErrStorageStoreUnreachable
	}
	founded := bytes.Equal(state.Genesis().GetOwnerSidecarId(), identity.SidecarId.Bytes())
	kept := storageStateStoreRef(destination.clone())
	if err := self.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.StoreHome, record.StoreHere = &kept, true
		if !founded && record.storeDirectoryGenesis(kept.GenesisSha256) == nil {
			record.StoresBeside = append(record.StoresBeside, bytes.Clone(kept.GenesisSha256))
		}
	}); err != nil {
		return err
	}
	component.reconcile()
	return nil
}

// Ends takeStoreHere for a move that was taken back, which leaves this device no holder.
func (self *Sidecar) leaveStoreHere() error {
	if err := self.updateStorageStateRecord(func(record *StorageStateRecord) { record.StoreHome, record.StoreHere = nil, false }); err != nil {
		return err
	}
	if component := self.storageComponent(); component != nil {
		component.reconcile()
	}
	return nil
}

// Runs a chosen move on from where it stands, holding the claim on it meanwhile.
func (self *storageHomeMover) GoOn(ctx context.Context, migrationId Id) error {
	engine := self.sidecar.StorageMigrations()
	if engine == nil {
		return ErrStorageMoveAway
	}
	release, err := engine.claimRun(migrationId)
	if err != nil {
		// its record is being changed at this moment
		return errors.Join(ErrStorageMoveAway, err)
	}
	defer release()
	migration, err := engine.Get(migrationId)
	if err != nil {
		return err
	}
	switch {
	case migration.State == SidecarMigrationDone:
		return nil
	case migration.openClash():
		// a repo waits for the person's answer, whose act goes on with the run
		return nil
	case migration.Home.Elsewhere:
		return self.goOnElsewhere(ctx, engine, migration)
	}
	// a removal's own run names this device, as its first step (nameRemoval), and nobody else signs that
	if !migration.Home.Committed && !migration.removesStore() {
		if err := self.named(ctx, migration); err != nil {
			return err
		}
	}
	if migration.State != SidecarMigrationRunning {
		if !migration.homeStopped() {
			// paused or failed: the person goes on
			return nil
		}
		// the source has stopped, and nobody but this device can bring the storage to its end
		migration.State, migration.Error = SidecarMigrationRunning, ""
		if err := engine.save(migration); err != nil {
			return err
		}
	}
	if _, err = engine.runClaimed(ctx, migration); err == nil {
		storageJobFollowed(ctx, self.sidecar)
	}
	return err
}

// Whether the network's log names this device the holder, as the person's yes had it do: the others follow it by that
// name. A naming whose post was lost, or that another admin signs too, is still on its way.
func (self *storageHomeMover) named(ctx context.Context, migration *SidecarMigration) error {
	if follower := self.sidecar.ConfigFollower(); follower != nil && follower.Client() != nil {
		if err := follower.Client().CatchUp(ctx); err != nil {
			return errors.Join(ErrStorageMoveAway, err)
		}
	}
	state, err := self.sidecar.verifiedConfigState()
	if err != nil {
		return errors.Join(ErrStorageMoveAway, err)
	}
	indexer, named := state.StoreIndexer()
	switch {
	case named && indexer.SidecarId == storageMigrateHolder(*migration.Destination):
		if migration.Home.Named {
			return nil
		}
		migration.Home.Named = true
		return self.sidecar.StorageMigrations().save(migration)
	case migration.Home.Named:
		return fmt.Errorf("%w: another device was named", ErrStorageMoveUnnamed)
	}
	return ErrStorageMoveApproval
}

// Looks how far the device is that makes the move: done once this device's clients use its store, and past the point where
// it goes back once the source's log has stopped for it.
func (self *storageHomeMover) goOnElsewhere(ctx context.Context, engine *StorageMigrationEngine, migration *SidecarMigration) error {
	if migration.Home.Enclave != nil {
		return self.goOnPushedElsewhere(ctx, engine, migration)
	}
	holderId := storageMigrateHolder(*migration.Destination)
	if self.sidecar.storageMoveOvertaken(migration, func(_ *ConfigState, namedId Id) bool { return namedId == holderId }) {
		return self.endOvertaken(engine, migration)
	}
	if inUse, initialized := self.sidecar.storageJoinInUse(); initialized && inUse.Mode == StorageModeNetwork && inUse.HolderId != nil && *inUse.HolderId == holderId {
		migration.State, migration.Home.Stage, migration.Home.Committed = SidecarMigrationDone, StorageHomeStageClear, true
		return engine.save(migration)
	}
	if component := self.sidecar.storageComponent(); component != nil && !migration.Home.Committed {
		if service := component.Service(); service != nil {
			if moved, err := service.ConfigSequencer().MovedTo(ctx, service.networkId); err == nil && moved != nil && moved.HolderId == holderId {
				migration.Home.Committed, migration.Home.Stage = true, StorageHomeStageArrive
				return engine.save(migration)
			}
		}
	}
	if state, err := self.sidecar.verifiedConfigState(); err == nil && !migration.Home.Committed {
		switch indexer, named := state.StoreIndexer(); {
		case named && indexer.SidecarId == holderId && !migration.Home.Named:
			migration.Home.Named = true
			if err := engine.save(migration); err != nil {
				return err
			}
		case migration.Home.Named && (!named || indexer.SidecarId != holderId):
			// another device was named since, by a person's act: this move is that one's no more
			return fmt.Errorf("%w: another device was named", ErrStorageMoveUnnamed)
		}
	}
	if self.away(ctx, holderId) {
		return fmt.Errorf("%w: the device that takes the storage", ErrStorageStoreUnreachable)
	}
	return nil
}

// Ends the record of a move whose new place was lost, with the storage gone on elsewhere: the person can put it away.
func (self *storageHomeMover) endOvertaken(engine *StorageMigrationEngine, migration *SidecarMigration) error {
	migration.Home.Committed = false
	return errors.Join(fmt.Errorf("%w: its new place was lost, and another device has the storage", ErrStorageMoveUnnamed), engine.save(migration))
}

// Whether our servers haven't heard from the device for so long that it is off. A device that they don't name isn't
// called off.
func (self *storageHomeMover) away(ctx context.Context, sidecarId Id) bool {
	if self.sidecar.sidecarApi == nil {
		return false
	}
	sidecarId = self.sidecar.storageHolderNow(sidecarId)
	served, err := self.sidecar.sidecarApi.StorageMovesWithDevices(ctx)
	if err != nil || served.NowMs == 0 {
		return false
	}
	return slices.ContainsFunc(served.Heard, func(device *StorageServedDevice) bool {
		return device != nil && device.SidecarId == sidecarId && storageHomeAwayInterval < time.UnixMilli(served.NowMs).Sub(time.UnixMilli(device.HeardAtMs))
	})
}

// Takes a chosen move back where it can still be; an unknown one is already gone.
func (self *storageHomeMover) Cancel(ctx context.Context, migrationId Id) error {
	engine := self.sidecar.StorageMigrations()
	if engine == nil {
		return ErrStorageMoveAway
	}
	migration, err := engine.Get(migrationId)
	if errors.Is(err, ErrStorageMigrationUnknown) {
		return nil
	}
	if err != nil {
		return err
	}
	if !migration.HomeCancels() {
		return ErrStorageHomeCommitted
	}
	if migration.Home.Enclave != nil {
		if err := self.takeBackPush(ctx, engine, migration); err != nil {
			return err
		}
	}
	if !storageRefHosted(migration.Source) {
		if err := self.sidecar.keepCancelledHolder(ctx, migration); err != nil {
			return err
		}
		// the device that has the storage is its holder again by name, or the other one would go on
		designation := &IndexerDesignation{SidecarId: self.sidecar.storageHolderNow(storageMigrateHolder(migration.Source)), home: true}
		if err := self.sidecar.designateStoreHolder(ctx, designation, nil); err != nil && !errors.Is(err, ErrSidecarActPending) {
			return err
		} else if err != nil && migration.pushedInto() != nil {
			// the log names the enclave until another admin has signed too: the record says that it is taken back, and goes then
			return nil
		}
	}
	if migration.Home.Elsewhere {
		release, err := engine.claimRun(migrationId)
		if err != nil {
			return err
		}
		defer release()
		return engine.forget(migrationId)
	}
	client := self.sidecar.EvsClient()
	if client == nil {
		return ErrStorageMoveAway
	}
	if err := engine.cancelHome(client.args.Store, migrationId); err != nil {
		return err
	}
	if migration.Home.Enclave != nil {
		// the store was this device's all the time
		return nil
	}
	// a device that gives the store back to the one that had it goes on using that one's
	return self.sidecar.leaveStoreHere()
}
