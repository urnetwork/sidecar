//go:build !sidecar_http && !ios_extension

// The Sidecar's storage component (§5.4's Storage paragraph, Start and Stop; D-CORE-21's device half; owner decision
// 816): added on every host (QD-1887), it learns the network's limits and so the device's storage mode, and where the
// host set SidecarConnectSettings.StorageEngines it holds the store this device holds and serves it through the storage
// service (storage_service.go), which it knows only by the seam in storage_held.go.
//
// Its limits half runs on every host, engines or none: the limits refresh, D-PROTO-25's restricted sessions and the
// downgrade grace's source, so the tier drives history (T56's store selection, session_cap.go), restricted sessions
// and the grace notices the same way on an app as on a daemon. Its store half needs the engines: a host with none
// (the sdk's local backend, which does not link them yet) holds no store, opens nothing and refuses an open
// (errStorageNoEngines), lists no island for pairing and proposes no move of an island it never held.
//
//	Opened   at each Open transition, before the first generation (SidecarStoreComponent): reads storage.state, and,
//	         on a host with engines, opens store/<network_id>/ through OpenStorageService where this device holds the
//	         current store: its
//	         island on Community with no store indexer, or the network store where this device is the store indexer,
//	         which only a daemon host holds; an app's or a browser's role holds only its island, and refuses a network
//	         store. After an upgrade the store it held stays open, its clients using it until a move ends (D-EVS-80; the
//	         store in use, storage_current_switch.go). Else Pro and Team, and a Community network whose store another
//	         device holds, open nothing. The person's cap in storage.state is the service's cap. A storage.state that
//	         reads Failed opens nothing
//	Attach   asks api for the limits now and each Storage.Device.LimitsRefreshInterval on the generation's api, on
//	         every host, and opens or closes the store when the mode they give moves
//	Locked   drains, fsyncs and closes the store (StorageService.Close)
//	Close    the same, for good
//
// An app's store runs its maintenance jobs, the shreds, erasure finishes and drops that take what a person deleted off
// the disk, only while the app is in front (§11.13.1's work row): syncAppOpen gives the service what the host last
// reported, at each report and as the store opens. A run cut off by the app closing starts again from the store's own
// objects at the next opening. A host with no foreground policy, a page among them, counts as in front while it runs.
//
// While it holds the network store it holds the instance (SidecarInstance.Hold), so a store indexer never auto-locks
// (§5.9's busy rule); an island takes no hold, its device locking as before. The service's figures (StoreBytes,
// CapBytes, DiskBytes, FreeBytes, Full, Migrations) reach SidecarStorageState through the source "service".
//
// The island it holds carries the pairing route, POST /evs/v1/store/pair, mounted with StorageRoutePairing and answered
// by the Sidecar (storage_pair_route.go), and remote mail, /mail/v1/remote/, mounted with StorageRoutePairedMail and
// answered by the Sidecar's mail client (mail_remote_server.go). Every store it holds carries the migration driver's
// route, POST /evs/v1/store/migrate, mounted with StorageRouteDriver and answered by the Sidecar's engine for an
// Owner's device (storage_migrate_remote.go), whose jobs end before the store closes. At each limits answer it records
// the designating island's whole move (storage_migrate_designate.go). The island registers evs/store marked island
// (syncPairingListen) while its person's pairing is open, a peer is paired or a hand-off is pending.
//
// A downgrade's grace reaches it through the source "grace" (storage_grace_status.go; §20.7; FS-136's device notices),
// which the component starts at each Opened, before the store opens, checks again at each limits answer, since the
// verified config that says whether this device is an Owner's may stand only after the first check, and closes at
// Locked and Close.
//
// At each Opened and each limits answer it sets D-PROTO-25's restricted sessions on for a Community mode (island or
// network) and off for hosted, so Pro and Team stay as they were. The switch, Sidecar.SetRestrictedSessions, is
// storage-restricted-session's (rpc_restricted.go), which comes after this component: the component finds it through
// storageRestrictedSessionsSwitch, and sets nothing on a build without it.
//
// Not here yet: the second store at store/<network_id>-<g8>/, which only a migration's record opens
// (storage-migrate-engine), and which this build has no record for.

package sidecar

import (
	"context"
	"errors"
	"sync"
	"time"
)

// The component's name, its keychain namespace and its directory's.
const storageComponentName = "storage"

// How long a store was open that is opened again at once after it ended on its own.
const storageReopenMinInterval = time.Minute

// An app's or a browser's role holds only its own island, never the network store (§5.4; D-TEAM-35).
var errStorageAppHostNetworkStore = errors.New("storage: an app or browser holds only its island, never the network store")

// No disk for the store: a host with no StorageFs whose instance keeps no directory.
var errStorageNoDisk = errors.New("storage: no disk for the store")

// No engines for the store: a host that set no StorageEngines holds no store (QD-1887).
var errStorageNoEngines = errors.New("storage: this host has no storage engines, so it holds no store")

// An enclave volume never holds an island or another network (QD-2184).
// Its grant must still stand for the whole life of an open store.
type storageIndexerVolume interface {
	indexerHolds(networkId Id) bool
}

// The component.
type storageComponent struct {
	volumeLock sync.Mutex
	sidecar    *Sidecar
	// nil on a host that set none: the limits half alone runs
	engines SidecarStorageEngines
	fs      StorageFs
	// what keeps the stores in the place of engines, nil for this program (storage_held.go)
	hostKeeper StorageKeeper
	// an app host's or a browser's role
	appHost bool
	// held from the read of the host's report to its effect on the store, so of two reports the newer one stands
	appOpenLock sync.Mutex
	// D-PROTO-25's switch, Sidecar.SetRestrictedSessions; nil on a build without it
	restrictedSessions func(on bool)

	stateLock sync.Mutex
	networkId *Id
	service   StorageHeld
	// this generation's api
	api *SidecarApi
	// ends the held store's reading on where its log went, and waits for it (storage_log_hosted_follow.go)
	stopFollow func()
	// this device's own store's merge into the hosted store (storage_merge_judge.go)
	merge storageMergeWatch
	// the store held is the network store
	network      bool
	releaseHold  func()
	removeSource func()
	// ends the migration driver's route's jobs before the store closes (storage_migrate_remote.go)
	closeDriver func()
	// the island's evs/store registration while pairing wants it (storage_pair_route.go)
	pairingListener *StorageListener
	closed          bool
	// a restore writes the store's disk, so nothing else opens it (storage_recover_alone_act.go)
	restoring bool
	// the check and the restore of an export, as a person asked for them (storage_recover_alone_run.go)
	restoreRun *StorageRestoreAloneRun
	// the readable copy a person takes out (takeout.go)
	takeout *Takeout
	// what the store's last opening answered
	openErr error
	// the downgrade grace's source and warnings while the instance is open (storage_grace_status.go)
	grace *StorageGraceStatus
}

// D-PROTO-25's restricted sessions switch on the Sidecar, which storage-restricted-session adds (rpc_restricted.go):
// true lets a Community peer whose admission does not stand here hold a restricted session, false keeps Hello as Pro
// and Team have it.
type storageRestrictedSessionsSwitch interface {
	SetRestrictedSessions(on bool)
}

// The storage component for settings, on every host (QD-1887): with the host's engines where it set them, and its
// limits half alone where it set none. Nil only for settings with no connect half.
func sidecarStorageComponentFor(sidecar *Sidecar, settings *SidecarSettings) SidecarComponent {
	if settings == nil || settings.Connect == nil {
		return nil
	}
	component := &storageComponent{
		sidecar:    sidecar,
		engines:    settings.Connect.StorageEngines,
		fs:         settings.Connect.StorageFs,
		hostKeeper: settings.Connect.StorageKeeper,
		appHost:    sidecarPhoneLeg || sidecarSettingsLeg == sidecarLegWorker || sidecar.foregroundOnly(),

		restoreRun: newStorageRestoreAloneRun(sidecar),
		takeout:    newTakeout(sidecar),
	}
	if restricted, ok := any(sidecar).(storageRestrictedSessionsSwitch); ok {
		component.restrictedSessions = restricted.SetRestrictedSessions
	}
	if elsewhere := component.storesElsewhere(); elsewhere != nil && sidecar.instance != nil {
		// stores of a network that ended here, which the instance's own start can't reach (identity_left_storage.go)
		sidecar.instance.resumeLeftStores(elsewhere)
		sidecar.instance.resumeKeptRemovals(component.storeAtElsewhere())
	}
	return component
}

// Lets the sidecar tell its storage component that the app opened.
func init() {
	sidecarStorageAppOpen = func(sidecar *Sidecar) {
		if storage := sidecar.storageComponent(); storage != nil {
			storage.syncAppOpen()
			sidecar.wakeStorageMoves()
		}
	}
}

// Starts or pauses the held store's jobs by whether the app is in front. A daemon's store runs them always.
func (self *storageComponent) syncAppOpen() {
	if !self.appHost {
		return
	}
	self.appOpenLock.Lock()
	defer self.appOpenLock.Unlock()
	open := self.sidecar.appInFront()
	self.stateLock.Lock()
	service := self.service
	self.stateLock.Unlock()
	if service != nil {
		service.SetAppOpen(open)
	}
}

// The component's name, "storage" (§5.4).
func (self *storageComponent) Name() string {
	return storageComponentName
}

// Asks api for the limits on the generation's api, then each refresh interval, opening or closing the store as the
// mode moves.
func (self *storageComponent) Attach(env *SidecarEnv) error {
	self.stateLock.Lock()
	self.api = env.SidecarApi
	service := self.service
	self.stateLock.Unlock()
	if service != nil {
		service.WakeHosted()
	}
	self.merge.wakeUp()
	go self.sidecar.runStorageLimits(env.Ctx, env.SidecarApi, self.limitsAnswered)
	return nil
}

// Read the migration bar before the first storage event, even when this device holds no store.
// Then start the grace warnings and open the store this device holds.
func (self *storageComponent) Opened(env *SidecarStoreEnv) {
	networkId := env.NetworkId
	self.stateLock.Lock()
	self.networkId = &networkId
	self.stateLock.Unlock()
	migrations := self.sidecar.StorageMigrations()
	self.openGrace()
	self.reconcile()
	// The local service announces its status when ready. A hosted device has no such source,
	// so announce restored records here. StorageChanged coalesces any duplicate.
	if migrations != nil && migrations.hasMigrationRecords() {
		self.sidecar.StorageChanged()
	}
}

// At Lock: ends a restore and a takeout, closes the grace's source, then drains, fsyncs and closes the held store.
func (self *storageComponent) Locked() {
	self.stateLock.Lock()
	self.networkId = nil
	self.stateLock.Unlock()
	if self.restoreRun != nil {
		// one that went on would finish for a device that may be gone
		self.restoreRun.locked(self.sidecar.enrolledNetworkId() == nil)
	}
	if self.takeout != nil {
		// its journal is of the store that closes now
		self.takeout.locked()
	}
	self.closeIslandPairings()
	self.closeGrace()
	self.closeStore()
}

// At the Sidecar's close: as at Lock, and island pairing's hand-off retries end.
func (self *storageComponent) Close() {
	self.stateLock.Lock()
	self.closed = true
	self.networkId = nil
	self.stateLock.Unlock()
	if self.restoreRun != nil {
		// a restore holds the store's disk
		self.restoreRun.close()
	}
	if self.takeout != nil {
		self.takeout.close()
	}
	self.closeIslandPairings()
	self.closeGrace()
	self.closeStore()
}

// Whether this host can hold a store: it set StorageEngines, or a StorageKeeper.
func (self *storageComponent) holdsStores() bool {
	return self.engines != nil || self.hostKeeper != nil
}

// What keeps this device's stores, nil on a host that holds none.
func (self *storageComponent) keeper() StorageKeeper {
	switch {
	case self.hostKeeper != nil:
		return self.hostKeeper
	case self.engines == nil || storageLocalKeeperOf == nil:
		return nil
	}
	return storageLocalKeeperOf(self.sidecar, self.engines, self.fs)
}

// Ends island pairing's engine with the island it pairs to. A host with no engines held no island, and leaves the
// pairing engine as it was before this component ran there.
func (self *storageComponent) closeIslandPairings() {
	if self.holdsStores() {
		self.sidecar.closeIslandPairings()
	}
}

// At each limits answer: opens or closes the store as the mode moved, then checks the grace's warnings again, since the
// verified config that says whether this device is an Owner's may stand only after the grace was first checked, and
// records the designating island's whole move once its log designates another device (storage_migrate_designate.go),
// which only a host that can hold the island does.
func (self *storageComponent) limitsAnswered() {
	// the first answer says which store is in use: what waits for that hears it now, not at the next read
	if self.sidecar.storeTracker().isProvisional() {
		self.sidecar.RefreshCurrentStore()
	}
	self.reconcile()
	if service := self.held(); service != nil {
		service.HostChanged()
	}
	self.merge.wakeUp()
	// who lets a recovering device in hangs on the plan
	self.sidecar.tellWaiting()
	self.stateLock.Lock()
	grace := self.grace
	open := !self.closed && self.networkId != nil
	self.stateLock.Unlock()
	if grace != nil {
		grace.Check()
	}
	if _, confined := self.fs.(storageIndexerVolume); !confined && open && self.holdsStores() {
		// the proposal reads only this device's verified state and its sealed records
		if _, err := self.sidecar.ProposeStorageMoves(context.Background()); err != nil {
			self.sidecar.log.Warningf("[storage]the designated move was not recorded: %s", err)
		}
	}
	// the Team may be paid since, and a move that the last process left goes on
	self.sidecar.wakeStorageMoves()
}

// Starts the downgrade grace's source and warnings for the open instance, once an Open transition: on an Owner's
// device, as the verified config names one, a warning due raises a storage event (storage_grace_status.go).
func (self *storageComponent) openGrace() {
	self.stateLock.Lock()
	start := !self.closed && self.networkId != nil && self.grace == nil
	self.stateLock.Unlock()
	if !start {
		return
	}
	grace := NewStorageGraceStatus(self.sidecar, self.sidecar.storageGraceOwnerDevice)
	self.stateLock.Lock()
	if self.closed || self.networkId == nil || self.grace != nil {
		self.stateLock.Unlock()
		grace.Close()
		return
	}
	self.grace = grace
	self.stateLock.Unlock()
}

// Removes the grace's source and stops its warnings.
func (self *storageComponent) closeGrace() {
	self.stateLock.Lock()
	grace := self.grace
	self.grace = nil
	self.stateLock.Unlock()
	if grace != nil {
		grace.Close()
	}
}

// The store this device holds, nil for none.
func (self *storageComponent) held() StorageHeld {
	self.stateLock.Lock()
	service := self.service
	self.stateLock.Unlock()
	if service != nil && !service.Standing() {
		return nil
	}
	return service
}

// Opens the store the mode says this device holds, or closes the one it no longer does, and sets restricted sessions
// by the mode. A host with no engines sets restricted sessions alone: it holds no store to open or close.
func (self *storageComponent) reconcile() {
	_, confined := self.fs.(storageIndexerVolume)
	if confined {
		self.volumeLock.Lock()
		defer self.volumeLock.Unlock()
	}
	self.stateLock.Lock()
	networkId := self.networkId
	closed := self.closed || self.restoring
	self.stateLock.Unlock()
	if closed || networkId == nil {
		return
	}
	self.applyRestrictedSessions()
	if !self.holdsStores() {
		return
	}
	hold, network, err := self.holds()
	if err != nil {
		self.sidecar.log.Warningf("[storage]no store opened: %s", err)
		self.closeStore()
		return
	}
	self.stateLock.Lock()
	open := self.service != nil
	same := open && self.network == network
	self.stateLock.Unlock()
	switch {
	case !hold:
		self.closeStore()
		self.stateLock.Lock()
		self.openErr = nil
		self.stateLock.Unlock()
		if err := self.sidecar.keepOldStorageApart(*networkId); err != nil && !errors.Is(err, errOldStorageUnsettled) {
			self.sidecar.log.Warningf("[storage]the old device's storage was not told apart yet: %s", err)
		}
	case same:
	default:
		self.closeStore()
		err := self.openStore(*networkId, network)
		self.stateLock.Lock()
		self.openErr = err
		self.stateLock.Unlock()
		if err != nil {
			self.sidecar.log.Warningf("[storage]the store did not open: %s", err)
		}
	}
	if confined {
		return
	}
	// Restore the island's evs/store listing and resume any unacknowledged hand-offs. A registration that cannot
	// be made yet is tried at the next reconcile.
	self.sidecar.islandPairings().syncListen()
}

// Sets D-PROTO-25's restricted sessions by the mode: on for Community's island and network modes, off for hosted,
// which every unknown mode reads as (StorageMode). Nothing where the Sidecar has no switch.
func (self *storageComponent) applyRestrictedSessions() {
	if self.restrictedSessions == nil {
		return
	}
	self.restrictedSessions(self.sidecar.StorageMode() != StorageModeHosted)
}

// Whether this device holds the current store, and whether it is the network store; where the plan made the hosted store
// current, whether it holds the store its clients still use, or one that is still being merged into the hosted store. An
// app host's role answers errStorageAppHostNetworkStore where the network store would be its own.
func (self *storageComponent) holds() (hold bool, network bool, err error) {
	record, err := self.sidecar.storageStateRecord()
	if err != nil {
		// Failed is never Absent: a store opened past it could lose the person's cap
		return false, false, err
	}
	mode := self.sidecar.StorageMode()
	identity := self.sidecar.currentIdentity()
	if volume, confined := self.fs.(storageIndexerVolume); confined &&
		(mode != StorageModeNetwork || identity == nil || !volume.indexerHolds(identity.NetworkId)) {
		return false, false, nil
	}
	mode, own, err := self.sidecar.ownStoreInUse()
	switch {
	case err == nil && !own && record.StoreMerge != nil && record.StoreMerge.keepsHomeOpen():
		// its clients use the hosted store already, and what it holds is still being brought there
		return true, record.StoreMerge.Network, nil
	case err != nil || !own:
		return false, false, err
	case mode == StorageModeNetwork && self.appHost:
		return false, false, errStorageAppHostNetworkStore
	}
	return true, mode == StorageModeNetwork, nil
}

// Opens store/<network_id>/ with the person's cap, holding the instance for the network store. A host with no engines
// refuses.
func (self *storageComponent) openStore(networkId Id, network bool) error {
	keeper := self.keeper()
	if keeper == nil {
		return errStorageNoEngines
	}
	if volume, confined := self.fs.(storageIndexerVolume); confined && (!network || !volume.indexerHolds(networkId)) {
		return ErrStorageStoreUnreachable
	}
	if network && self.appHost {
		return errStorageAppHostNetworkStore
	}
	record, err := self.sidecar.storageStateRecord()
	if err != nil {
		return err
	}
	placeId, err := self.openingPlace(context.Background(), networkId, network)
	if err != nil {
		return err
	}
	settings := *self.sidecar.storageSettings()
	settings.CapByteCount = record.capByteCount(self.sidecar.storageSettings())
	service, err := keeper.OpenHeld(context.Background(), &StorageHeldArgs{
		NetworkId: networkId, PlaceId: placeId, Settings: &settings, AppHost: self.appHost, Network: network,
		Host: storageHeldHost{sidecar: self.sidecar},
	})
	if err != nil {
		return err
	}
	// before anybody reaches it: a store that was given over takes no write
	if err := self.openMergedHome(context.Background(), service); err != nil {
		service.Close()
		return err
	}
	if err := self.openNewRepos(context.Background(), service); err != nil {
		service.Close()
		return err
	}
	// the pairing route, answered by the Sidecar's pairing engine, never the keyless service (storage_pair_route.go)
	if _, confined := self.fs.(storageIndexerVolume); !confined {
		if err := self.sidecar.mountIslandPairing(service, network); err != nil {
			service.Close()
			return err
		}
		// Remote mail for paired devices is separate from network reception.
		if err := self.sidecar.mountMailRemote(service, network); err != nil {
			service.Close()
			return err
		}
	}
	// the migration driver's route, answered by the Sidecar's engine for an Owner's device (storage_migrate_remote.go)
	closeDriver := func() {}
	if _, confined := self.fs.(storageIndexerVolume); !confined {
		closeDriver, err = self.sidecar.mountStoreMigrateDriver(service)
		if err != nil {
			service.Close()
			return err
		}
	} else if !service.Standing() {
		service.Close()
		return ErrStorageStoreUnreachable
	}
	var releaseHold func()
	if network && self.sidecar.instance != nil {
		releaseHold = self.sidecar.instance.Hold()
	}
	removeSource := self.sidecar.RegisterStorageStatusSource("service", func(state *SidecarStorageState) {
		status, err := service.Status()
		if err != nil {
			return
		}
		state.StoreBytes = status.StoreBytes
		state.CapBytes = status.CapBytes
		state.DiskBytes = status.DiskBytes
		state.FreeBytes = status.FreeBytes
		// While this device changes stores, the write queue can have said it of the store it moves to.
		state.Full = state.Full || status.Full
		// A migration can appear in both sources. Keep the larger count whichever source registered first.
		state.Migrations = max(state.Migrations, len(status.Migrations))
		waitsFor, err := service.AloneWaitsFor(context.Background())
		state.HolderReachable, state.HolderRestored = true, err == nil && waitsFor != nil
	})
	self.stateLock.Lock()
	if self.closed || self.restoring || self.networkId == nil || *self.networkId != networkId {
		self.stateLock.Unlock()
		removeSource()
		closeDriver()
		if releaseHold != nil {
			releaseHold()
		}
		return service.Close()
	}
	self.service = service
	self.network = network
	self.releaseHold = releaseHold
	self.removeSource = removeSource
	self.closeDriver = closeDriver
	followCtx, cancelFollow := context.WithCancel(context.Background())
	followed := sync.WaitGroup{}
	self.stopFollow = func() {
		cancelFollow()
		followed.Wait()
	}
	followed.Go(func() { self.followHostedLog(followCtx, service) })
	followed.Go(func() { self.followMerge(followCtx, service, network) })
	self.stateLock.Unlock()
	// one that ends on its own, with the program that has it (storage_program.go), opens again
	openedAt := self.sidecar.clock.Now()
	context.AfterFunc(service.Context(), func() { self.storeEnded(service, openedAt) })
	self.sidecar.ownStoreOpened()
	// after the store is published, so a report that came while it opened is not lost
	service.HostChanged()
	self.syncAppOpen()
	self.sidecar.StorageChanged()
	return nil
}

// Opens the store again where service was the one held and nobody here closed it. One that ended soon after it opened waits
// for the next limits answer, so a program that ends each time isn't started without a break.
func (self *storageComponent) storeEnded(service StorageHeld, openedAt time.Time) {
	if !self.closeHeld(service) {
		return
	}
	self.sidecar.log.Warningf("[storage]the store ended on its own")
	if self.sidecar.clock.Now().Sub(openedAt) < storageReopenMinInterval {
		self.stateLock.Lock()
		self.openErr = ErrStorageStoreUnreachable
		self.stateLock.Unlock()
	} else {
		self.reconcile()
	}
	self.sidecar.StorageChanged()
}

// Drains, fsyncs and closes the store held, releasing its hold. Nothing held is nothing to do.
func (self *storageComponent) closeStore() {
	self.closeHeld(nil)
}

// closeStore, for one that ended only while it is still the one held. The answer is whether a store closed.
func (self *storageComponent) closeHeld(ended StorageHeld) bool {
	self.stateLock.Lock()
	service := self.service
	if ended != nil && service != ended {
		self.stateLock.Unlock()
		return false
	}
	releaseHold := self.releaseHold
	removeSource := self.removeSource
	closeDriver := self.closeDriver
	pairingListener := self.pairingListener
	stopFollow := self.stopFollow
	self.stopFollow = nil
	self.service = nil
	self.network = false
	self.releaseHold = nil
	self.removeSource = nil
	self.closeDriver = nil
	self.pairingListener = nil
	self.stateLock.Unlock()
	if pairingListener != nil {
		// the store's evs/store registration ends before its service does
		pairingListener.Close()
	}
	if service == nil {
		return false
	}
	if stopFollow != nil {
		stopFollow()
	}
	if removeSource != nil {
		removeSource()
	}
	if closeDriver != nil {
		// the route's jobs stop as a kill would, before the store they run on closes
		closeDriver()
	}
	if err := service.Close(); err != nil {
		self.sidecar.log.Warningf("[storage]the store closed with an error: %s", err)
	}
	if releaseHold != nil {
		releaseHold()
	}
	return true
}

// Registers the island held on evs/store, marked island with its Genesis digest, or drops the registration, as wanted
// says. No island open, or one whose Genesis this device has not read, registers nothing and says so.
func (self *storageComponent) syncPairingListen(ctx context.Context, networkId Id, wanted bool) error {
	self.stateLock.Lock()
	if ctx.Err() != nil || self.networkId == nil || *self.networkId != networkId {
		self.stateLock.Unlock()
		return ErrStorageStoreUnreachable
	}
	service, network, listener := self.service, self.network, self.pairingListener
	if !wanted || service == nil || network {
		self.pairingListener = nil
		self.stateLock.Unlock()
		if listener != nil {
			listener.Close()
		}
		if wanted {
			return errors.New("storage: this device holds no open island")
		}
		return nil
	}
	self.stateLock.Unlock()
	if listener != nil {
		return nil
	}
	ref := self.sidecar.currentStoreRef()
	if ref.Mode != StorageModeIsland || len(ref.GenesisSha256) == 0 {
		return errors.New("storage: the island's Genesis is not read yet")
	}
	listener, err := NewStorageListener(ctx, &StorageListenerArgs{
		Sidecar:      self.sidecar,
		Service:      service,
		Mark:         SocketStoreAppModeIsland,
		StoreGenesis: ref.GenesisSha256,
		Settings:     self.sidecar.storageSettings(),
	})
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	if ctx.Err() != nil || self.service != service || self.pairingListener != nil {
		// the store closed, or another call registered first
		self.stateLock.Unlock()
		listener.Close()
		return nil
	}
	self.pairingListener = listener
	self.stateLock.Unlock()
	return nil
}

// Sets the person's cap on the store held, if any: storage.cap's effect at once.
func (self *storageComponent) setCap(capByteCount int64) error {
	service := self.held()
	if service == nil {
		return nil
	}
	return service.SetCap(capByteCount)
}

// Why the store this device is to hold isn't open: what its last opening answered. Nil while it is open, before its first
// opening, and on a device that is to hold none. ErrStorageUnsupported where it can't keep one at all, as a browser
// without a private file system, ErrStorageHeld while another program has it, and ErrStorageDiskFull.
func (self *Sidecar) StorageOpenError() error {
	storage := self.storageComponent()
	if storage == nil {
		return nil
	}
	storage.stateLock.Lock()
	defer storage.stateLock.Unlock()
	return storage.openErr
}

// The storage component listed on this Sidecar, nil for none.
func (self *Sidecar) storageComponent() *storageComponent {
	leg, ok := self.leg.(*sidecarConnectLeg)
	if !ok {
		return nil
	}
	for _, component := range leg.componentList() {
		if storage, ok := component.(*storageComponent); ok {
			return storage
		}
	}
	return nil
}

// Applies a cap the person set to the store this device holds, if it holds one.
func (self *Sidecar) applyStorageCap(capByteCount int64) error {
	if storage := self.storageComponent(); storage != nil {
		return storage.setCap(capByteCount)
	}
	return nil
}
