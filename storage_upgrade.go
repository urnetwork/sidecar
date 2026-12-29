//go:build !sidecar_http && !ios_extension

// The move of a device's whole storage, its log and settings among them, to the hosted store (§7.9's upgrade row; §20's
// upgrade; owner decision 1322): the mover that storage_move_run.go's runner drives, on the device that holds the
// storage.
//
//	Look    (this file) what would move and what stands in the way, by this device's own log and disk. Nothing of the
//	        log or the settings leaves the device (1348): api is asked for the price and for the devices it knows
//	Agree   (storage_upgrade_agree.go) the person's yes: the hosted designation in the log, api's first look at the log,
//	        and the full admission of the paired devices that the look named
//	GoOn    (storage_upgrade_run.go) the log, then the settings, then every other repo, then the clean-up, each step in
//	        the record before the next begins
//
// The network's storage is this device's until each part of it is open with the hosted store, so whatever stops the move
// leaves everything in use where it is then. What a later device brings in after that is storage_upgrade_second.go's.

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

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Gives the storage's moves the mover of teams.
func init() {
	// it holds a store open, so with it ur.io's page would have the whole storage service in its program, which opens none.
	// Its other program has both (sidecar_page_whole_leg.go)
	if !sidecarEnrolledPageLeg || sidecarPageWholeLeg {
		newStorageTeamMover = makeStorageTeamMover
	}
}

// A Sidecar's mover. Whether a move can begin is our servers' word (Look): until they are open for it, none is offered.
func makeStorageTeamMover(sidecar *Sidecar) StorageTeamMover {
	mover := &storageTeamMover{sidecar: sidecar}
	mover.readsDesignation = mover.peersReadDesignation
	return mover
}

// How long the look waits for the network's other devices to say which app they run.
const storageUpgradeHelloTimeout = 10 * time.Second

// How often a step begins again because the log went on meanwhile, before it leaves the rest to the next run.
const storageUpgradeTipAttemptCount = 5

// The mover of the storage this device holds.
type storageTeamMover struct {
	sidecar *Sidecar
	// which of these clients run an app that reads the hosted designation; a seam for tests
	readsDesignation func(ctx context.Context, clientIds []Id) map[Id]bool
	// this device's way to the network's log after it gave its own store over, nil for none under way
	change *storageFollowerChange
}

var _ StorageTeamMover = (*storageTeamMover)(nil)

// The storage that this device holds and its network uses: the open store, its log's verified state and this device.
type storageUpgradeSource struct {
	service  *StorageService
	ref      StorageStoreRef
	state    *ConfigState
	identity *SidecarIdentity
	api      *SidecarApi
}

// The storage this device would move: nil where it holds none, or one whose log is not the network's own.
func (self *storageTeamMover) source() (*storageUpgradeSource, error) {
	identity, api, component := self.sidecar.currentIdentity(), self.sidecar.computeApi(), self.sidecar.storageComponent()
	if identity == nil || component == nil {
		return nil, nil
	}
	service := component.Service()
	inUse, initialized := self.sidecar.storageJoinInUse()
	if service == nil || !initialized || storageRefHosted(inUse) || inUse.HolderId == nil || *inUse.HolderId != identity.SidecarId {
		return nil, nil
	}
	if api == nil {
		return nil, ErrStorageMoveAway
	}
	state, err := self.sidecar.verifiedConfigState()
	if err != nil {
		return nil, err
	}
	if !storageJoinStateOf(state, inUse) {
		return nil, nil
	}
	ref := inUse.clone()
	ref.GenesisSha256 = bytes.Clone(state.genesisChain[:])
	return &storageUpgradeSource{service: service, ref: ref, state: state, identity: identity, api: api}, nil
}

// See StorageTeamMover.
func (self *storageTeamMover) Look(ctx context.Context) (*StorageTeamLook, error) {
	source, err := self.source()
	if err != nil || source == nil {
		return nil, err
	}
	if source.ref.Mode == StorageModeIsland && self.sidecar.storageJoinIslandWaits() {
		return nil, nil
	}
	if moved, err := self.onlyCleans(source); err != nil || moved {
		return nil, err
	}
	hosted, err := hostedLogStand(ctx, source.api)
	if err != nil {
		return nil, err
	}
	switch hosted.State {
	case ConfigLogMoveWriting, ConfigLogMoveAdopted:
		if !bytes.Equal(hosted.GenesisSha256, source.ref.GenesisSha256) {
			// the network's log is with the hosted store already, and it is another one: this storage follows as a later
			// device's
			return nil, nil
		}
		return self.lookOn(ctx, source)
	}
	if _, returning, err := source.returning(ctx, hosted); err != nil {
		return nil, err
	} else if returning {
		return self.lookOn(ctx, source)
	}
	return self.lookAt(ctx, source)
}

// Whether everything of source is with our servers, and this device still uses it only until it has cleaned up what it
// kept, which may take days (§11.13.1): its move is done for the person (SidecarMigration.shownState), and nothing is left
// to offer.
func (self *storageTeamMover) onlyCleans(source *storageUpgradeSource) (bool, error) {
	engine := self.sidecar.StorageMigrations()
	if engine == nil {
		return false, ErrStorageMoveAway
	}
	migrations, err := engine.List()
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(migrations, func(migration *SidecarMigration) bool {
		return migration.toServers() && migration.State != SidecarMigrationDone && migration.shownState() == SidecarMigrationDone &&
			bytes.Equal(migration.Source.GenesisSha256, source.ref.GenesisSha256)
	}), nil
}

// The look at a storage whose log the hosted store has, or is writing, while this device's record of that move is lost:
// the yes to it was given, and the rest of it is left. The devices that came since bring their own storage later.
func (self *storageTeamMover) lookOn(ctx context.Context, source *storageUpgradeSource) (*StorageTeamLook, error) {
	look := &StorageTeamLook{MigrationId: NewId(), Source: source.ref.clone()}
	now := self.sidecar.clock.Now()
	if !storageMigrateDriverStanding(source.state, source.identity.SidecarId, source.identity.IdentityPublicKey, now) {
		look.Blocked = StorageMoveBlockedOwner
		return look, nil
	}
	_, err := self.count(ctx, source, look, now)
	return look, err
}

// Fills look with the repos and what they hold, and answers the largest one's bytes.
func (self *storageTeamMover) count(ctx context.Context, source *storageUpgradeSource, look *StorageTeamLook, now time.Time) (int64, error) {
	repos, err := self.inventory(ctx, source, now)
	if err != nil {
		return 0, err
	}
	largest := int64(0)
	look.ByteCount = 0
	for _, repo := range repos {
		if repo.Stays != nil {
			repo.ObjectCount, repo.ByteCount = 0, 0
		}
		look.ByteCount += repo.ByteCount
		largest = max(largest, repo.ByteCount)
	}
	look.Repos = repos
	look.Stays = self.sidecar.storageStays(source.state, repos)
	look.Estimate = time.Duration(look.ByteCount/self.byteRate()+1) * time.Second
	return largest, nil
}

// Where the network's log stands at api. Servers that know no moves say that the network keeps its own.
func hostedLogStand(ctx context.Context, api *SidecarApi) (*ConfigLogMove, error) {
	move, err := api.ConfigLogMove(ctx, nil)
	if storageLogNotAtHosted(err) {
		return &ConfigLogMove{}, nil
	}
	return move, err
}

// The look at source, which stands in the way in the order that the person can do something about it.
func (self *storageTeamMover) lookAt(ctx context.Context, source *storageUpgradeSource) (*StorageTeamLook, error) {
	now := self.sidecar.clock.Now()
	look := &StorageTeamLook{MigrationId: NewId(), Source: source.ref.clone()}
	names := self.sidecar.deviceNames()
	blocked := func(reason string, sidecarId Id) (*StorageTeamLook, error) {
		look.Blocked, look.BlockedName = reason, names[sidecarId]
		return look, nil
	}
	if !storageMigrateDriverStanding(source.state, source.identity.SidecarId, source.identity.IdentityPublicKey, now) {
		return blocked(StorageMoveBlockedOwner, Id{})
	}
	busy, err := self.busy()
	if err != nil {
		return nil, err
	}
	if busy {
		return blocked(StorageMoveBlockedBusy, Id{})
	}
	largest, err := self.count(ctx, source, look, now)
	if err != nil {
		return nil, err
	}
	check, err := source.api.CheckConfigLogMove(ctx, nil, look.ByteCount, 0)
	if isConfigLogMoveCode(err, configLogMoveNotOpenCode) {
		return nil, errStorageMoveClosed
	}
	if err != nil {
		return nil, err
	}
	stranger, err := self.lookAtDevices(ctx, source, check.Devices, names, look, now)
	if err != nil {
		return nil, err
	}
	if look.Blocked != "" {
		return look, nil
	}
	if stranger != nil {
		return blocked(StorageMoveBlockedLetIn, stranger.SidecarId)
	}
	if missing := self.missingRoom(largest); 0 < missing {
		look.NeedByteCount = missing
		return blocked(StorageMoveBlockedRoom, Id{})
	}
	_, run, err := self.readLog(ctx, source)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		self.sidecar.log.Warningf("[storage]this device's own check refuses its log: %s", err)
		return blocked(StorageMoveBlockedRefused, Id{})
	}
	look.NeedsSecond = self.needsSecond(run.State(), source.identity.SidecarId, look.LetIn, check.Devices)
	return look, nil
}

// Whether another migration of this device's stands half-way, or its own store is being merged. One that nobody started
// stands in nobody's way.
func (self *storageTeamMover) busy() (bool, error) {
	engine := self.sidecar.StorageMigrations()
	if engine == nil {
		return false, ErrStorageMoveAway
	}
	migrations, err := engine.List()
	if err != nil {
		return false, err
	}
	for _, migration := range migrations {
		if migration.State != SidecarMigrationDone && migration.Destination != nil && !migration.toServers() {
			return true, nil
		}
	}
	record, err := self.sidecar.storageStateRecord()
	if err != nil {
		return false, err
	}
	return record.StoreMerge.home() != storageMergeHomeInUse, nil
}

// Every repo of the log but the config repo, with what the store holds of it.
func (self *storageTeamMover) inventory(ctx context.Context, source *storageUpgradeSource, now time.Time) ([]*SidecarMigrationRepo, error) {
	client, err := self.sidecar.storageMigrationClient(ctx, source.ref)
	if err != nil {
		return nil, err
	}
	repos, err := storageMigrationReposFrom(source.state, source.identity.SidecarId, now)
	if err != nil {
		return nil, err
	}
	if err := storageUpgradeRights(source.state, source.identity.SidecarId, repos, now); err != nil {
		return nil, err
	}
	held := []*SidecarMigrationRepo{}
	for _, repo := range repos {
		if !repo.Admin {
			// the look names who is an admin of it
			if err := self.countHere(ctx, source, repo); err != nil {
				return nil, err
			}
			held = append(held, repo)
			continue
		}
		err := storageMigrateListObjects(ctx, client, repo.RepoId, func(object *protocol.EvsListedObject) error {
			repo.ObjectCount += 1
			repo.ByteCount += int64(object.GetByteCount())
			repo.WholeArrival = repo.WholeArrival || storageUpgradeMovedBefore(object)
			return nil
		})
		if err == nil && !repo.WholeArrival {
			// the page says before the yes that changes to such a repo wait while it moves
			var home *protocol.EvsRepoObject
			home, err = client.Repo(repo.RepoId).object(ctx)
			repo.WholeArrival = home.GetMovedGkmFloor() != 0
		}
		if storageUpgradeNoRepo(err) || storageUpgradeGone(err) {
			// the log knows it, and nobody has written to it, or it was deleted
			continue
		}
		if err != nil {
			return nil, err
		}
		held = append(held, repo)
	}
	return held, nil
}

// The families of a repo's objects that its sizes are made of. A version's statement, 1 KiB at most, isn't counted.
func storageUpgradeCountedFamilies() []string {
	return []string{string(EvsMirrorMapParts), "reseed", string(EvsMirrorSegments), string(EvsMirrorSlots)}
}

// Fills repo, which another device administers, with what this device's own disk holds of it. A store lists a repo's
// objects for its admins alone, and the yes that makes this device one comes after the page has said how much moves and
// what it costs (DESIGN-UI ST13). One whose folders stay moves nothing.
func (self *storageTeamMover) countHere(ctx context.Context, source *storageUpgradeSource, repo *SidecarMigrationRepo) error {
	if repo.Stays != nil {
		return nil
	}
	store := source.service.Backend().BlobStore()
	cluster, err := store.FirstCluster()
	if err != nil {
		return err
	}
	home, _, err := ReadEvsRepoObject(ctx, cluster, repo.RepoId)
	if errors.Is(err, ErrEvsRepoNotFound) {
		// nobody has written to it
		return nil
	}
	if err != nil {
		return err
	}
	switch home.GetState() {
	case protocol.EvsRepoState_EVS_REPO_DELETED, protocol.EvsRepoState_EVS_REPO_SHREDDING, protocol.EvsRepoState_EVS_REPO_SHREDDED,
		protocol.EvsRepoState_EVS_REPO_MOVED:
		// what is left of it goes
		return nil
	}
	repo.WholeArrival = home.GetMovedGkmFloor() != 0
	for _, family := range storageUpgradeCountedFamilies() {
		held := cluster
		if family == string(EvsMirrorSegments) {
			if held, err = store.SegmentCluster(); err != nil {
				return err
			}
		}
		prefix := family + "/" + EvsKeyId(repo.RepoId) + "/"
		for after, more := "", true; more; {
			var infos []*BlobInfo
			if infos, more, err = held.List(ctx, prefix, after, storageUpgradeRepoListCount); err != nil {
				return err
			}
			for _, info := range infos {
				after = info.Key
				repo.ObjectCount += 1
				repo.ByteCount += info.ByteCount
				repo.WholeArrival = repo.WholeArrival || family == "reseed"
			}
		}
	}
	return nil
}

// Whether a store answered that it holds no such repo.
func storageUpgradeNoRepo(err error) bool {
	return IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
}

// Whether a store answered that the repo is deleted there, or moved away.
func storageUpgradeGone(err error) bool {
	return IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED) ||
		IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_SHREDDING) || IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED)
}

// The bytes a second that an estimate counts with.
func (self *storageTeamMover) byteRate() int64 {
	if rate := self.sidecar.storageMigrateSettings().EstimateByteRate; 0 < rate {
		return rate
	}
	return DefaultSidecarStorageSettings().Migrate.EstimateByteRate
}

// What this device's disk lacks for a second copy of the largest repo, 0 for nothing or not known.
func (self *storageTeamMover) missingRoom(byteCount int64) int64 {
	status := self.sidecar.StorageStatus()
	if !status.HolderThis || status.DiskBytes <= 0 {
		return 0
	}
	return max(0, byteCount+self.sidecar.storageSettings().ReserveByteCount-status.FreeBytes)
}

// Reads the network's devices from its log and api's list into look: those the yes lets in, those with a storage of their
// own, and one that runs too old an app (Blocked update). stranger is a device that api knows and the log doesn't.
func (self *storageTeamMover) lookAtDevices(ctx context.Context, source *storageUpgradeSource, known []*ConfigLogMoveDevice, names map[Id]string,
	look *StorageTeamLook, now time.Time) (stranger *ConfigLogMoveDevice, err error) {
	timeMs := max(source.state.timeMs, now.UnixMilli())
	asked := []Id{}
	sidecarIds := map[Id]Id{}
	for _, device := range known {
		if device.SidecarId == source.identity.SidecarId {
			continue
		}
		row, standing := source.state.standingSidecar(device.SidecarId, timeMs)
		if !standing || !bytes.Equal(row.GetIdentityKeySha256(), device.IdentityKeySha256) {
			if stranger == nil {
				stranger = device
			}
			continue
		}
		if row.GetEphemeral() || configRowReadOnly(row) {
			// a sandbox ends by itself, and a page takes its code anew at each visit
			continue
		}
		asked = append(asked, device.ClientId)
		sidecarIds[device.ClientId] = device.SidecarId
		if !configRowPaired(row) {
			continue
		}
		paired := StorageTeamDevice{ClientId: device.ClientId, Name: names[device.SidecarId], PairedMillis: row.GetAdmittedTimeMs(), SidecarId: device.SidecarId}
		look.LetIn = append(look.LetIn, paired)
		// a paired device holds a storage of its own: pairing joins two of them
		look.Others = append(look.Others, paired)
	}
	if len(asked) == 0 {
		return stranger, nil
	}
	reads := self.readsDesignation(ctx, asked)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	for _, clientId := range asked {
		if !reads[clientId] {
			look.Blocked, look.BlockedName = StorageMoveBlockedUpdate, names[sidecarIds[clientId]]
			return nil, nil
		}
	}
	return stranger, nil
}

// Which of clientIds said in their Hello that they read the hosted designation. One that doesn't answer isn't named.
func (self *storageTeamMover) peersReadDesignation(ctx context.Context, clientIds []Id) map[Id]bool {
	reads := map[Id]bool{}
	subprotocol := self.sidecar.runningSubprotocol()
	if subprotocol == nil {
		return reads
	}
	ctx, cancel := context.WithTimeout(ctx, storageUpgradeHelloTimeout)
	defer cancel()
	var readsLock sync.Mutex
	var asking sync.WaitGroup
	for _, clientId := range clientIds {
		asking.Add(1)
		go func() {
			defer asking.Done()
			if err := subprotocol.EnsureHello(ctx, clientId); err != nil {
				return
			}
			if peer, ok := subprotocol.PeerIdentity(clientId); ok && peer.Features&SubprotocolFeatureReadsHostedStorage != 0 {
				readsLock.Lock()
				defer readsLock.Unlock()
				reads[clientId] = true
			}
		}()
	}
	asking.Wait()
	return reads
}

// Whether letting one of the devices in takes more signatures than this device's.
func (self *storageTeamMover) needsSecond(state *ConfigState, ownId Id, letIn []StorageTeamDevice, known []*ConfigLogMoveDevice) bool {
	for _, device := range letIn {
		sidecarId, ok := storageUpgradeSidecarId(known, device.ClientId)
		if !ok {
			continue
		}
		memberId, ok := configRowMember(state.SidecarRow(sidecarId))
		if ok && 1 < state.AdmissionSigning(ownId, sidecarId, memberId).SignaturesNeeded {
			return true
		}
	}
	return false
}

// The sidecar that api knows by clientId.
func storageUpgradeSidecarId(known []*ConfigLogMoveDevice, clientId Id) (Id, bool) {
	for _, device := range known {
		if device.ClientId == clientId {
			return device.SidecarId, true
		}
	}
	return Id{}, false
}

// The whole log of source's store as the hosted store takes it over, read from the store itself and checked by this
// device as api checks it.
func (self *storageTeamMover) readLog(ctx context.Context, source *storageUpgradeSource) (*ConfigReseedUpload, *ConfigAdoptedRun, error) {
	service := source.service
	upload := &ConfigReseedUpload{}
	for after := uint64(0); ; {
		page, err := service.sequencer.Read(ctx, service.networkId, after)
		if err != nil {
			return nil, nil, err
		}
		if after == 0 {
			upload.SignedGenesis = page.SignedGenesis
		}
		upload.Entries = append(upload.Entries, page.Entries...)
		upload.Rows = append(upload.Rows, page.Rows...)
		if !page.More {
			break
		}
		if page.Tip.GetVersion() <= after {
			return nil, nil, fmt.Errorf("%w: the log's reads stall after position %d", ErrStorageMigrationState, after)
		}
		after = page.Tip.GetVersion()
	}
	if digest := sha256.Sum256(upload.SignedGenesis); !bytes.Equal(digest[:], source.ref.GenesisSha256) {
		return nil, nil, ErrConfigHandoffLog
	}
	run, err := verifyConfigAdoptRun(DefaultConfigLogSettings(), upload.SignedGenesis, upload.Entries, configAdoptRows(upload.Rows))
	if err != nil {
		return nil, nil, err
	}
	if run.state.NetworkId() != service.networkId || !run.onChain(source.state.Pin()) {
		// the store's log goes on past what this device verified, and never beside it
		return nil, nil, ErrConfigHandoffLog
	}
	if upload.ConfigPushes, err = self.readConfigPushes(ctx, source, run.state, upload.Entries); err != nil {
		return nil, nil, err
	}
	run, err = VerifyConfigHandoff(upload.SignedGenesis, upload.Entries, upload.Rows, upload.ConfigPushes)
	if err != nil {
		return nil, nil, err
	}
	return upload, run, nil
}

// The config repo's pushes that go with the log. Where the log no longer has its first base, the receiver takes the ones
// from its first retained base on and can't see the earlier ones: this device walks all of them itself.
func (self *storageTeamMover) readConfigPushes(ctx context.Context, source *storageUpgradeSource, state *ConfigState, entries [][]byte) ([][]byte, error) {
	configRepoId, err := IdFromBytes(state.Genesis().GetConfigRepoId())
	if err != nil {
		return nil, err
	}
	client, err := self.sidecar.storageMigrationClient(ctx, source.ref)
	if err != nil {
		return nil, err
	}
	version := state.Base().GetConfigVersion()
	pushes, err := client.ReadConfigPushes(ctx, configRepoId, 0, version)
	if err != nil {
		return nil, err
	}
	if err := CheckWholeConfigPushes(configRepoId, state.Base(), pushes); err != nil {
		return nil, err
	}
	after, err := ConfigHandoffPushesAfter(state.NetworkId(), entries)
	if err != nil {
		return nil, err
	}
	if uint64(len(pushes)) < after {
		return nil, errors.New("storage: the log's first base names a version that the settings don't have")
	}
	return pushes[after:], nil
}

// See storageLogAt.
func (self *storageTeamMover) awaitLog(ctx context.Context, pin *bridge.AuthPin) (*ConfigState, error) {
	return storageLogAt(ctx, self.sidecar, pin)
}

// The verified state of the network's log once it holds pin's position.
func storageLogAt(ctx context.Context, sidecar *Sidecar, pin *bridge.AuthPin) (*ConfigState, error) {
	follower := sidecar.ConfigFollower()
	if follower == nil || follower.Client() == nil {
		return nil, ErrSidecarActNoAuthority
	}
	return follower.Client().WaitForPin(ctx, pin.GetVersion())
}
