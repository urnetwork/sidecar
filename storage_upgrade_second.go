//go:build !sidecar_http && !ios_extension

// The person's later devices, each bringing its own storage into the log that the first one's move left with the hosted
// store (owner decision 1339; STORE-MOVE.md). The hosted store's log names the device (its designation), and the person
// says yes once more on the device itself (owner decision 1357). One stage after the other, each going on from the record:
//
//	ask       nothing of this device is entered anywhere
//	wait      until it's this device's turn. Then its repos are entered in the network's log (storage_second_enter.go)
//	files     a hidden copy of each there, while this device goes on using its own store
//	switch    the change-over, in about a minute without writes (storage_second_switch.go). Until the merge entry was sent
//	          every fault opens the store here again. Once it stands, nothing goes back
//	together  what both sides have once is brought together, and what moved goes here (storage_second_together.go)
//
// What can't be brought over stays on this device, is counted and never deleted. In doubt nothing is filed, nobody is let
// in, and the store here stays in use.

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
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The network's log shows repos as deleted that this device still uses, and here is their only whole copy. The person
// deletes them here too, or saves their files, and tries again.
var ErrStorageMergeDeletedThere = errors.New("storage: the network deleted folders that this device still uses")

// The store here holds more repos than the network's log names for one move (ConfigHostedMergeRepoMaxCount), and one that it
// doesn't name never opens. The person deletes some here, and tries again.
var ErrStorageMergeTooMany = errors.New("storage: this device holds more folders, agents and lists than one move takes")

// What the record of a second device's storage holds beside every migration's. Its Repos are those that keep their ids.
type SidecarMigrationSecond struct {
	// What both sides have once, each with the network's own, which it's brought together with after the change-over.
	Pairs []*SidecarMigrationPair `json:"pairs,omitempty"`
	// Repos that stay on this device: the network's log has no place for them, or they aren't this person's to move.
	StayIds []Id `json:"stay_ids,omitempty"`
	// The devices removed here that stay in the network by the person's answer.
	KeptIds []Id `json:"kept_ids,omitempty"`
	// The device or the session that the person was asked about last. An answer is about no other.
	AskedDeviceId  *Id `json:"asked_device_id,omitempty"`
	AskedSessionId *Id `json:"asked_session_id,omitempty"`
	// Those of ReaderNames, as the person's yes was asked for them.
	ReaderIds []Id `json:"reader_ids,omitempty"`
	// The change-over began to close the store here, and it wasn't opened again since.
	Closed bool `json:"closed,omitempty"`
	// The merge entry stands: the store here is never opened again.
	Given bool `json:"given,omitempty"`
	// The record was lost after the merge entry was sent, and made anew from both logs.
	Rebuilt bool `json:"rebuilt,omitempty"`
}

// A repo that both sides have once.
type SidecarMigrationPair struct {
	RepoId     Id                `json:"repo_id"`
	WithRepoId Id                `json:"with_repo_id"`
	Kind       protocol.RepoKind `json:"kind"`
	ByteCount  int64             `json:"byte_count,omitempty"`
	// The pass that only compares found nothing missing, and how much can't be brought over.
	Compared    bool `json:"compared,omitempty"`
	BehindCount int  `json:"behind_count,omitempty"`
}

// Whether a change-over closed the store here and neither gave it over nor opened it again, whatever stage the record went
// back to.
func (self *SidecarMigrationSecond) closedHere() bool {
	return self != nil && self.Closed && !self.Given
}

// A copy that shares nothing with this one, nil for nil.
func (self *SidecarMigrationSecond) clone() *SidecarMigrationSecond {
	if self == nil {
		return nil
	}
	copied := *self
	copied.Pairs = make([]*SidecarMigrationPair, len(self.Pairs))
	for i, pair := range self.Pairs {
		pairCopy := *pair
		copied.Pairs[i] = &pairCopy
	}
	copied.StayIds, copied.KeptIds, copied.ReaderIds = slices.Clone(self.StayIds), slices.Clone(self.KeptIds), slices.Clone(self.ReaderIds)
	copied.AskedDeviceId, copied.AskedSessionId = storageMigrateCloneId(self.AskedDeviceId), storageMigrateCloneId(self.AskedSessionId)
	return &copied
}

// One call of GoOn for a second device's record.
type storageSecondRun struct {
	mover     *storageTeamMover
	engine    *StorageMigrationEngine
	migration *SidecarMigration
	component *storageComponent
	service   *StorageService
	network   bool
	identity  *SidecarIdentity
	api       *SidecarApi
	// Both stores as open made them, nil before.
	move   *storageMigrationRun
	home   *StorageMigrationStoreClients
	hosted *StorageMigrationStoreClients
}

// The held store that migration brings in, whichever store this device uses by now.
func (self *storageTeamMover) newSecondRun(ctx context.Context, engine *StorageMigrationEngine, migration *SidecarMigration) (*storageSecondRun, error) {
	identity, api, component := self.sidecar.currentIdentity(), self.sidecar.computeApi(), self.sidecar.storageComponent()
	if identity == nil || api == nil || component == nil {
		return nil, ErrStorageMoveAway
	}
	held, network := component.heldNetwork()
	// a store that ur.io's other program keeps is not brought in from here
	service, _ := held.(*StorageService)
	if service == nil {
		return nil, fmt.Errorf("%w: the store that is brought in is not open", ErrStorageMoveAway)
	}
	genesisSha256, _, begun, err := storageOwnGenesis(ctx, service)
	if err != nil {
		return nil, err
	}
	if !begun || migration.Second == nil || migration.Destination == nil || migration.Destination.Mode != StorageModeHosted ||
		migration.Source.HolderId == nil || *migration.Source.HolderId != identity.SidecarId || service.networkId != identity.NetworkId ||
		!bytes.Equal(migration.Source.GenesisSha256, genesisSha256[:]) || bytes.Equal(migration.Destination.GenesisSha256, genesisSha256[:]) {
		return nil, fmt.Errorf("%w: this device doesn't hold the store that is brought in", ErrStorageMigrationState)
	}
	return &storageSecondRun{
		mover: self, engine: engine, migration: migration, component: component, service: service, network: network,
		identity: identity, api: api,
	}, nil
}

// Goes on with a second device's record, whose run the caller has claimed. One stage a call: the runner asks before each
// whether the files may go.
func (self *storageTeamMover) goOnSecond(ctx context.Context, engine *StorageMigrationEngine, migration *SidecarMigration) error {
	stage := migration.Stage
	if migration.Second.closedHere() {
		// cut before it opened: that comes first, and needs nobody's yes
		stage = StorageMoveStageSwitch
	}
	if stage == StorageMoveStageAsk {
		return nil
	}
	run, err := self.newSecondRun(ctx, engine, migration)
	if err != nil {
		return storageUpgradeMissing(err)
	}
	defer run.close()
	switch stage {
	case StorageMoveStageWait:
		err = run.wait(ctx)
	case StorageMoveStageFiles:
		err = run.copyFiles(ctx)
	case StorageMoveStageSwitch:
		err = run.changeOver(ctx)
	case StorageMoveStageTogether:
		err = run.bringTogether(ctx)
	default:
		err = ErrStorageMigrationState
	}
	if err != nil && migration.Second.Given && ctx.Err() == nil {
		// it only waits from now on, so this is the one place that says why
		self.sidecar.log.Warningf("[storage]this device's storage isn't all with our servers yet: %s", err)
	}
	return storageUpgradeMissing(err)
}

// Writes the move down as it stands.
func (self *storageSecondRun) save() error {
	return self.engine.save(self.migration)
}

// Goes to the stage, which is written down before anything of it is done.
func (self *storageSecondRun) begin(stage StorageMoveStage) error {
	self.migration.Stage = stage
	return self.save()
}

// Both logs as they are now. The hosted store's has to be the one that the person said yes to.
func (self *storageSecondRun) look(ctx context.Context) (*storageMergeLook, error) {
	look, err := self.component.lookAtMerge(ctx, self.service)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(look.hosted.genesisChain[:], self.migration.Destination.GenesisSha256) {
		return nil, fmt.Errorf("%w: the hosted store keeps another log", ErrStorageMigrationState)
	}
	return look, nil
}

// See StorageTeamMover. A store that was given over, or whose merge entry was sent, and whose record is lost, goes on
// without a new yes: it was given, and the hosted store holds what was given over.
func (self *storageTeamMover) Next(ctx context.Context) (*SidecarMigration, error) {
	engine, component := self.sidecar.StorageMigrations(), self.sidecar.storageComponent()
	if engine == nil || component == nil {
		return nil, nil
	}
	record, err := self.sidecar.storageStateRecord()
	if err != nil {
		if errors.Is(err, errStorageStateNoNetwork) {
			return nil, nil
		}
		return nil, err
	}
	if !component.mergeMayStand(record.StoreMerge) {
		self.tellApart(component, false)
		return nil, nil
	}
	if joined, err := self.nextJoined(ctx, engine, component); joined != nil || err != nil {
		return joined, err
	}
	if record.StoreMerge.home() == storageMergeHomeInUse {
		if busy, err := self.busy(); err != nil || busy {
			return nil, err
		}
	}
	source, err := self.source()
	if err != nil {
		return nil, err
	}
	if source == nil && record.StoreMerge.keepsHomeOpen() {
		// this device uses the hosted store already, and what it held isn't all there
		source = self.givenSource(component)
	}
	if source == nil {
		self.tellApart(component, false)
		return nil, nil
	}
	look, err := component.lookAtMerge(ctx, source.service)
	inUse := record.StoreMerge.home() == storageMergeHomeInUse
	switch {
	case errors.Is(err, errStorageMergeNoLog), errors.Is(err, ErrStorageMergeNotTrusted), errors.Is(err, ErrStorageMigrationIncomplete):
		// nothing there yet, or the person compares its number first (Sidecar.StorageMergeNumber)
		self.tellApart(component, storageSecondLeftOut(look, err, inUse))
		return nil, nil
	case err != nil:
		return nil, err
	}
	self.tellApart(component, storageSecondLeftOut(look, nil, inUse))
	if moveId, given := storageSecondGivenMove(look); given {
		source.state, source.ref.GenesisSha256 = look.own, bytes.Clone(look.sourceGenesisSha256[:])
		return self.recordGiven(ctx, engine, source, look, moveId)
	}
	if !inUse || !storageSecondDesignated(look) {
		return nil, nil
	}
	return self.recordSecond(ctx, engine, source, look, NewId())
}

// Whether a look at the hosted store's log finds a network that this device's own store, in use, has no way into yet: a
// person would compare a number first, which no page asks for (Sidecar.StorageMergeNumber), or the first device's yes
// didn't name this one (storageSecondDesignated).
func storageSecondLeftOut(look *storageMergeLook, err error, inUse bool) bool {
	if err != nil {
		return errors.Is(err, ErrStorageMergeNotTrusted)
	}
	return inUse && look.hosted.genesisChain != look.sourceGenesisSha256 && !storageSecondDesignated(look)
}

// Keeps whether this device's own store stays outside the hosted one with no move offered, which the storage's status
// says (SidecarStorageState.Apart).
func (self *storageTeamMover) tellApart(component *storageComponent, apart bool) {
	if component.merge.apart.Swap(apart) != apart {
		self.sidecar.StorageChanged()
	}
}

// The store that this device holds, whichever it uses, without its log; nil for none.
func (self *storageTeamMover) givenSource(component *storageComponent) *storageUpgradeSource {
	identity, api := self.sidecar.currentIdentity(), self.sidecar.computeApi()
	held, network := component.heldNetwork()
	// a store that ur.io's other program keeps is not brought in from here
	service, _ := held.(*StorageService)
	if identity == nil || api == nil || service == nil {
		return nil
	}
	mode := StorageModeIsland
	if network {
		mode = StorageModeNetwork
	}
	return &storageUpgradeSource{service: service, ref: StorageStoreRef{Mode: mode, HolderId: &identity.SidecarId}, identity: identity, api: api}
}

// The move that gave this device's store over, or whose entry it sent, while its designation stands; false for none.
func storageSecondGivenMove(look *storageMergeLook) (Id, bool) {
	home, mark := judgeStorageMergeHome(look.mark, look.ownId, look.ownKey, look.sourceGenesisSha256, look.hosted)
	if home != storageMergeHomeGiven && home != storageMergeHomeWaits {
		return Id{}, false
	}
	return mark.MigrationId, mark.MigrationId != (Id{})
}

// Files the lost record anew at the change-over, from both logs as they are now.
func (self *storageTeamMover) recordGiven(ctx context.Context, engine *StorageMigrationEngine, source *storageUpgradeSource, look *storageMergeLook, moveId Id) (*SidecarMigration, error) {
	if _, err := engine.Get(moveId); !errors.Is(err, ErrStorageMigrationUnknown) {
		return nil, err
	}
	hostedAcl, err := look.hosted.Acl()
	if err != nil {
		return nil, err
	}
	migration, split, err := self.newSecondRecord(ctx, source, look)
	if err != nil {
		return nil, err
	}
	migration.MigrationId, migration.Stage, migration.Second.Rebuilt = moveId, StorageMoveStageSwitch, true
	moving := split.moving
	split.moving = nil
	for _, repo := range moving {
		if hostedAcl.Repo(repo.RepoId) != nil {
			split.moving = append(split.moving, repo)
		} else {
			// it was never entered, so it wasn't given over
			split.stays = append(split.stays, repo)
		}
	}
	split.record(migration, self.byteRate())
	return migration.clone(), engine.save(migration)
}

// Whether the hosted store's log names this device as one whose store is still to come.
func storageSecondDesignated(look *storageMergeLook) bool {
	if look.hosted.genesisChain == look.sourceGenesisSha256 {
		// the first device's own move
		return false
	}
	home, _ := judgeStorageMergeHome(look.mark, look.ownId, look.ownKey, look.sourceGenesisSha256, look.hosted)
	return home == storageMergeHomeInUse && hostedStorageComesFrom(look.hosted, look.ownId)
}

// Files the record migrationId that asks for the person's yes, in the place of any that has this id.
func (self *storageTeamMover) recordSecond(ctx context.Context, engine *StorageMigrationEngine, source *storageUpgradeSource, look *storageMergeLook, migrationId Id) (*SidecarMigration, error) {
	migration, split, err := self.newSecondRecord(ctx, source, look)
	if err != nil {
		return nil, err
	}
	migration.MigrationId = migrationId
	split.record(migration, self.byteRate())
	if err := self.nameReconnects(migration, look, self.sidecar.clock.Now()); err != nil {
		return nil, err
	}
	return migration.clone(), engine.save(migration)
}

// A second device's record at its question, and what becomes of each repo here, which it doesn't hold yet.
func (self *storageTeamMover) newSecondRecord(ctx context.Context, source *storageUpgradeSource, look *storageMergeLook) (*SidecarMigration, *storageSecondSplit, error) {
	held, err := self.inventory(ctx, source, self.sidecar.clock.Now())
	if err != nil {
		return nil, nil, err
	}
	split, err := splitStorageSecond(look.own, look.hosted, look.ownId, held)
	if err != nil {
		return nil, nil, err
	}
	destination := StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: bytes.Clone(look.hosted.genesisChain[:])}
	migration := &SidecarMigration{
		MigrationId: NewId(), Reason: SidecarMigrationUpgrade, State: SidecarMigrationRunning, Stage: StorageMoveStageAsk,
		Detected: true, Source: source.ref.clone(), Destinations: []StorageStoreRef{destination}, Destination: &destination,
		RoomByteCount: -1, Second: &SidecarMigrationSecond{},
	}
	if strings.TrimSpace(migration.Source.Name) == "" {
		// what is brought over is told apart by it: "notes (Laptop)"
		migration.Source.Name = self.sidecar.deviceNames()[look.ownId]
	}
	return migration, split, nil
}

// Names the clients that are connected again after the change-over (owner decisions 1347 and 1394), and what was deleted
// here and goes with this device's store: it can be restored until then. A name that isn't known leaves it to its id.
func (self *storageTeamMover) nameReconnects(migration *SidecarMigration, look *storageMergeLook, now time.Time) error {
	repoIds := []Id{}
	for _, repo := range migration.Repos {
		repoIds = append(repoIds, repo.RepoId)
	}
	_, head, _ := self.sidecar.computeConfigHead()
	reconnect, err := StorageMergeReconnects(look.own, head, look.hosted, repoIds, now)
	if err != nil {
		return err
	}
	migration.ReconnectNames, migration.DepositingNames = reconnect.Names, reconnect.DepositingNames
	deletedIds, err := storageRestorableRepos(look.own, now)
	if err != nil {
		return err
	}
	names, _ := self.sidecar.RepoNames()
	migration.TrashNames = nil
	for _, repoId := range deletedIds {
		name := strings.TrimSpace(names[repoId])
		if name == "" {
			name = storageLeftName(repoId, look.own.Repo(repoId).GetKind())
		}
		migration.TrashNames = append(migration.TrashNames, name)
	}
	return nil
}

// See StorageTeamMover. The yes counts for what the record names and nothing else: what turns out different later asks
// again (storage_second_enter.go).
func (self *storageTeamMover) ApproveSecondStorage(ctx context.Context, migrationId Id, names StorageSecondNames) error {
	engine := self.sidecar.StorageMigrations()
	if engine == nil {
		return ErrStorageMoveAway
	}
	migration, err := engine.Get(migrationId)
	if err != nil {
		return err
	}
	if migration.Stage != StorageMoveStageAsk || migration.Second == nil || migration.State != SidecarMigrationRunning {
		return ErrStorageMigrationState
	}
	run, err := self.newSecondRun(ctx, engine, migration)
	if err != nil {
		return err
	}
	look, err := run.look(ctx)
	if err != nil {
		return err
	}
	next := StorageMoveStageWait
	if _, given := storageSecondGivenMove(look); given {
		// the record is from before a yes that was given and carried out
		next = StorageMoveStageSwitch
	} else if !storageSecondDesignated(look) {
		if !self.sidecar.followsHostedLog(look.hosted) {
			return ErrStorageMergeNotDesignated
		}
		if !names.in(migration) {
			return ErrStorageMigrationState
		}
		// it joined the network's store before that moved up, so nobody named it (storage_second_joined.go)
		if err := self.designateJoined(ctx, look); err != nil {
			return err
		}
	}
	approved := false
	if _, err := engine.updateRecord(migrationId, func(current *SidecarMigration) {
		if current.Stage == StorageMoveStageAsk && names.in(current) {
			current.Stage, approved = next, true
		}
	}); err != nil {
		return err
	}
	if !approved {
		return ErrStorageMigrationState
	}
	return nil
}

// A second device's running record, for an answer to what its run asked.
func (self *storageTeamMover) askingSecond(migrationId Id) (*StorageMigrationEngine, *SidecarMigration, error) {
	engine := self.sidecar.StorageMigrations()
	if engine == nil {
		return nil, nil, ErrStorageMoveAway
	}
	migration, err := engine.Get(migrationId)
	if err != nil {
		return nil, nil, err
	}
	if migration.Second == nil || migration.State != SidecarMigrationRunning {
		return nil, nil, ErrStorageMigrationState
	}
	return engine, migration, nil
}

// See StorageTeamMover. The answer is about the device that the run asked about last, whatever else was removed since.
func (self *storageTeamMover) AnswerRemovedDevice(ctx context.Context, migrationId Id, remove bool) error {
	engine, migration, err := self.askingSecond(migrationId)
	if err != nil {
		return err
	}
	if migration.Second.AskedDeviceId == nil {
		return ErrStorageMigrationState
	}
	deviceId := *migration.Second.AskedDeviceId
	if remove {
		run, err := self.newSecondRun(ctx, engine, migration)
		if err != nil {
			return err
		}
		if _, err := run.look(ctx); err != nil {
			return err
		}
		network, err := self.sidecar.OpenStorageMergeDestination(ctx, *migration.Destination)
		if err != nil {
			return err
		}
		defer network.Close()
		if row := network.Config.State().SidecarRow(deviceId); gkmRowStanding(row) {
			if err := self.fileAt(ctx, network, storageSecondStatement{
				signedType: bridge.SignedType_SIGNED_SIDECAR_REVOKE,
				body:       &bridge.SidecarRevoke{SidecarId: deviceId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED},
			}); err != nil {
				return err
			}
			if gkmRowStanding(network.Config.State().SidecarRow(deviceId)) {
				return fmt.Errorf("%w: the network's log doesn't show the removal yet", ErrStorageMoveAway)
			}
		}
	}
	_, err = engine.updateRecord(migrationId, func(current *SidecarMigration) {
		if current.Second.AskedDeviceId == nil || *current.Second.AskedDeviceId != deviceId {
			return
		}
		current.Second.AskedDeviceId = nil
		if !remove && !slices.Contains(current.Second.KeptIds, deviceId) {
			current.Second.KeptIds = append(current.Second.KeptIds, deviceId)
		}
	})
	return err
}

// See StorageTeamMover.
func (self *storageTeamMover) PauseSession(ctx context.Context, migrationId Id) error {
	_, migration, err := self.askingSecond(migrationId)
	if err != nil {
		return err
	}
	if migration.Second.AskedSessionId == nil {
		return ErrStorageMigrationState
	}
	for _, agent := range self.runningSessions() {
		if agent.Id() == *migration.Second.AskedSessionId {
			agent.AbortAs(&HarnessOrigin{Kind: HarnessOriginPerson})
		}
	}
	return nil
}

// The sessions that answer on this device now, the oldest first. It starts no session component.
func (self *storageTeamMover) runningSessions() []HarnessAgent {
	return self.sidecar.runningSessions()
}

// See StorageTeamMover. A device is named only where this one let it in itself: the log tells no client's id.
func (self *storageTeamMover) Others(ctx context.Context) ([]StorageTeamDevice, error) {
	component, identity, engine := self.sidecar.storageComponent(), self.sidecar.currentIdentity(), self.sidecar.StorageMigrations()
	if component == nil || identity == nil || engine == nil {
		return nil, nil
	}
	state := component.merge.log.state()
	if state == nil {
		// this device's store has the network's own log, or this device follows the hosted one already
		verified, err := self.sidecar.verifiedConfigState()
		if err != nil {
			return nil, nil
		}
		state = verified
	}
	migrations, err := engine.List()
	if err != nil {
		return nil, err
	}
	clientIds := map[Id]Id{}
	for _, migration := range migrations {
		if migration.Upgrade != nil {
			for _, device := range migration.Upgrade.LetIn {
				clientIds[device.SidecarId] = device.ClientId
			}
		}
	}
	names := self.sidecar.deviceNames()
	others := []StorageTeamDevice{}
	for _, designation := range state.HostedStorageSources() {
		clientId, known := clientIds[designation.SidecarId]
		if !known || designation.SidecarId == identity.SidecarId {
			continue
		}
		if _, given := state.HostedStoreMerge(designation.SidecarId); given {
			// its files are there, and it only brings the rest together
			continue
		}
		others = append(others, StorageTeamDevice{
			ClientId: clientId, Name: names[designation.SidecarId], PairedMillis: state.SidecarRow(designation.SidecarId).GetAdmittedTimeMs(),
		})
	}
	return others, nil
}
