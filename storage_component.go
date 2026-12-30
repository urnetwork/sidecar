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
//	         which only a daemon host holds; an app's or a browser's role holds only its island, and of a network
//	         store that island alone, while it gives it to the device its log names (storage_give_island.go). After an
//	         upgrade the store it held stays open, its clients using it until a move ends (D-EVS-80; the store in use,
//	         storage_current_switch.go). Else Pro and Team, and a Community network whose store another device holds,
//	         open nothing. The person's cap in storage.state is the service's cap. A storage.state that reads
//	         Failed opens nothing
//	Identified  once the device's identity is read, before the first generation too (SidecarStoreIdentityComponent):
//	         opens the network store where this device is its indexer, which a process's first Opened cannot tell. No
//	         answer of api is needed for it, so a store indexer that starts offline, or after its account closed,
//	         serves what is on its disk
//	retry    a store that did not open, as on a full disk, is tried again each Storage.Device.OpenRetryInterval, and
//	         until it opens the status says why it is not (retryOpen). So is one that ended on its own soon after it
//	         opened (storeEnded)
//	Attach   asks api for the limits now and each Storage.Device.LimitsRefreshInterval on the generation's api, on
//	         every host, and opens or closes the store when the mode they give moves. Where its ask fails, the next
//	         answer another part of the Sidecar gets, as the follower's first use does, opens or closes it as well
//	app      an app's or a browser's stores run their jobs, the nightly count that a cap waits for among them, while
//	         the app is in front (followApp): from each store's open, off the network too, until the host reports the
//	         app away, and again when it is back
//	listing  the island's evs/store registration follows its log at each pass of the join (followPairingListen): the
//	         streams of a device its newest state refuses reset, and a registration the service ended is made anew
//	Locked   drains, fsyncs and closes the store (StorageService.Close)
//	Close    the same, for good
//
// An app's store runs its maintenance jobs, the shreds, erasure finishes and drops that take what a person deleted off
// the disk, only while the app is in front (§11.13.1's work row): followApp gives each open store what the host last
// reported, at each report and as a store opens. A run cut off by the app closing starts again from the store's own
// objects at the next opening. A host with no foreground policy, a page among them, counts as in front while it runs.
//
// While it holds the network store it holds the instance (SidecarInstance.Hold), so a store indexer never auto-locks
// (§5.9's busy rule); an island takes no hold, its device locking as before, and nor does an app's or a browser's, given
// away or not. The service's figures (StoreBytes, CapBytes, DiskBytes, FreeBytes, Full, Migrations) reach
// SidecarStorageState through the source "service".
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
// Once this device joins another store, the island it left stays open as its move's source, for its own calls alone
// (storage_component_source.go).
//
// A store an export brought back stands beside the current one at store/<network_id>-<g8>/, and stays there once it is
// the store in use (storage_component_restored.go).

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"time"
)

// The component's name, its keychain namespace and its directory's.
const storageComponentName = "storage"

// How long a store was open that is opened again at once after it ended on its own.
const storageReopenMinInterval = time.Minute

// An app's or a browser's role holds only its own island, never the network store (§5.4; D-TEAM-35), but for that
// island on its way to the device that takes it over (storage_give_island.go).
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
	// held while an enclave's volume opens or closes its store
	volumeLock sync.Mutex
	sidecar    *Sidecar
	// nil on a host that set none: the limits half alone runs
	engines SidecarStorageEngines
	fs      StorageFs
	// what keeps the stores in the place of engines, nil for this program (storage_held.go)
	hostKeeper StorageKeeper
	// an app host's or a browser's role
	appHost bool

	// D-PROTO-25's switch, Sidecar.SetRestrictedSessions; nil on a build without it
	restrictedSessions func(on bool)

	// held from the read of the host's report to its effect on an app host's stores, so of two reports the newer one stands
	appLock sync.Mutex

	stateLock sync.Mutex
	// one goroutine opens or closes the store by the mode now, and must look again once done (reconcile)
	reconciling    bool
	reconcileAgain bool
	// closed once that goroutine is done, nil while none looks (heldSettled)
	reconciled chan struct{}
	networkId  *Id
	// why the held store did not open, "" while it is open or none is held, with the status's source that says so and
	// the end of the wait for the next try (retryOpen)
	notOpen       string
	notOpenSaid   string
	removeNotOpen func()
	stopRetry     func() bool
	service       StorageHeld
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
	// one goroutine lists the island again after the service ended its registration; the wait before the next try, 0
	// for none, and what ends it (relistPairing)
	relisting   bool
	relistRetry time.Duration
	stopRelist  func() bool
	closed      bool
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
	// the island this device left, open as its move's source (storage_component_source.go)
	source storageSourceStore
	// the store an export brought back, open beside the current one until its log admits this device
	// (storage_component_restored.go)
	restored storageRestoredStore
	// names the current store's directory where that is the restored store's own, nil for store/<network_id>/
	directoryGenesis []byte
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
	if sidecar != nil {
		sidecar.expectStorageLimits()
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
	if elsewhere := component.removeStoresElsewhere(); elsewhere != nil && sidecar.instance != nil {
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
			storage.followApp()
			sidecar.wakeStorageMoves()
		}
	}
}

// The component's name, "storage" (§5.4).
func (self *storageComponent) Name() string {
	return storageComponentName
}

// Whether another device has a stream open to the island this one holds, which counts as a local request (§5.9). The
// network's store needs no answer here, since its holder stands as an indexer.
func (self *storageComponent) Active() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.pairingListener != nil && 0 < self.pairingListener.StreamCount()
}

// Asks api for the limits on the generation's api, then each refresh interval, opening or closing the store as the
// mode moves.
func (self *storageComponent) Attach(env *SidecarEnv) error {
	if err := self.sidecar.attachStorageCopies(env); err != nil {
		return err
	}
	// an enclave's own storage answers the same call itself, to the device that started it (enclave_store_reopen_guest.go)
	if _, confined := self.fs.(storageIndexerVolume); !confined {
		if err := self.sidecar.attachEnclaveStoreRead(env); err != nil {
			return err
		}
	}
	self.stateLock.Lock()
	self.api = env.SidecarApi
	service := self.service
	self.stateLock.Unlock()
	if service != nil {
		service.WakeHosted()
	}
	self.merge.wakeUp()
	go self.sidecar.runStorageLimits(env.Ctx, env.SidecarApi, self.limitsAnswered)
	self.followApp()
	return nil
}

// Runs the jobs of an app host's open stores while its app is in front and pauses them while it is not (§11.13.1's work
// row). A daemon's stores always run theirs.
func (self *storageComponent) followApp() {
	if !self.appHost {
		return
	}
	// one at a time, so the newest answer stands last
	self.appLock.Lock()
	defer self.appLock.Unlock()
	open := self.sidecar.appInFront()
	self.stateLock.Lock()
	services := []StorageHeld{}
	if self.service != nil {
		services = append(services, self.service)
	}
	for _, service := range []*StorageService{self.source.service, self.restored.service} {
		if service != nil {
			services = append(services, service)
		}
	}
	self.stateLock.Unlock()
	for _, service := range services {
		service.SetAppOpen(open)
	}
}

// Read the migration bar before the first storage event, even when this device holds no store.
// Then start the grace warnings and open the store this device holds.
func (self *storageComponent) Opened(env *SidecarStoreEnv) {
	networkId := env.NetworkId
	self.stateLock.Lock()
	self.networkId = &networkId
	self.stateLock.Unlock()
	// before the first limits answer, which can come ahead of the join's first pass: with no holder source the network
	// store's holder would read itself as an island, and close and reopen the store under its clients
	self.sidecar.installStorageJoinHolder()
	migrations := self.sidecar.StorageMigrations()
	self.sidecar.installStorageBring()
	self.sidecar.installStorageBack()
	self.sidecar.installStorageCopies()
	self.openGrace()
	self.reconcile()
	// The local service announces its status when ready. A hosted device has no such source,
	// so announce restored records here. StorageChanged coalesces any duplicate.
	if migrations != nil && migrations.hasMigrationRecords() {
		self.sidecar.StorageChanged()
	}
}

// Opens the store this device holds where Opened could not tell that it does (SidecarStoreIdentityComponent): the network
// store's holder is known by its identity.
func (self *storageComponent) Identified() {
	self.reconcile()
}

// At Lock: ends a restore and a takeout, closes the grace's source, then drains, fsyncs and closes the held store.
func (self *storageComponent) Locked() {
	self.sidecar.lockStorageBack()
	self.sidecar.lockStorageCopies()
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
	self.openEnded()
	self.closeIslandPairings()
	self.closeGrace()
	self.closeSource()
	self.closeRestored()
	self.closeStore()
}

// At the Sidecar's close: as at Lock, and island pairing's hand-off retries end.
func (self *storageComponent) Close() {
	self.sidecar.closeStorageBack()
	self.sidecar.lockStorageCopies()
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
	self.openEnded()
	self.closeIslandPairings()
	self.closeGrace()
	self.closeSource()
	self.closeRestored()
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
// which only a host that can hold the island does. The join's pass, which waits for the tier, runs again at once: a
// network store's restarted holder listens for the other devices then, not at the pass's next retry.
func (self *storageComponent) limitsAnswered() {
	// the first answer says which store is in use: what waits for that hears it now, not at the next read
	if self.sidecar.storeTracker().isProvisional() {
		self.sidecar.RefreshCurrentStore()
	}
	defer self.sidecar.storageJoin().signal(false)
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
	if open {
		if _, remote := self.sidecar.remoteStoreBeforeUpgrade(); remote != nil {
			// the pass below looks whether another device's store moved up
			self.sidecar.startStorageJoin()
		}
		if err := self.sidecar.handBackHostedLog(context.Background()); err != nil {
			self.sidecar.log.Warningf("[storage]the hosted log was not handed back: %s", err)
		}
	}
	if _, confined := self.fs.(storageIndexerVolume); !confined && open && self.holdsStores() {
		// the proposal reads this device's verified state and its sealed records, and before an upgrade's asks api for a log
		if _, err := self.sidecar.ProposeStorageMoves(context.Background()); err != nil {
			self.sidecar.log.Warningf("[storage]the designated move was not recorded: %s", err)
		}
	}
	// the Team may be paid since, and a move that the last process left goes on
	self.sidecar.wakeStorageMoves()
	self.sidecar.wakeEndedRepos()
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

// The store this device holds once nobody opens or closes it any more, nil for none. A device that is named the network's
// holder has its island close and open again as the network's store: whoever asks in between, on a person's word, isn't told
// that this device holds none. Never from within reconcile, which it would wait for.
func (self *storageComponent) heldSettled(ctx context.Context) (StorageHeld, error) {
	for {
		self.stateLock.Lock()
		reconciled := self.reconciled
		self.stateLock.Unlock()
		if service := self.held(); service != nil || reconciled == nil {
			return service, nil
		}
		select {
		case <-reconciled:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// Opens the store the mode says this device holds, or closes the one it no longer does, and sets restricted sessions
// by the mode. A host with no engines sets restricted sessions alone: it holds no store to open or close.
//
// One runs at a time: the run loop, each generation's limits answers and a move's end call it, and a second would find
// the store's lock taken by the first. A call that meets one at work has it look again and does not wait, since that
// one, closing the store, may be waiting for the caller's own request or job to end.
func (self *storageComponent) reconcile() {
	if _, confined := self.fs.(storageIndexerVolume); confined {
		self.volumeLock.Lock()
		defer self.volumeLock.Unlock()
		self.reconcileOnce()
		return
	}
	starts := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.reconciling {
			self.reconcileAgain = true
			return false
		}
		self.reconciling, self.reconciled = true, make(chan struct{})
		return true
	}()
	for starts {
		self.reconcileOnce()
		starts = func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			again := self.reconcileAgain
			self.reconcileAgain, self.reconciling = false, again
			if !again {
				close(self.reconciled)
				self.reconciled = nil
			}
			return again
		}()
	}
}

// One look at the mode, and what it asks of the store. Under volumeLock or reconciling.
func (self *storageComponent) reconcileOnce() {
	_, confined := self.fs.(storageIndexerVolume)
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
		self.openEnded()
		self.closeStore()
		self.syncSource()
		return
	}
	directoryGenesis := self.currentDirectoryGenesis()
	self.stateLock.Lock()
	open := self.service != nil
	same := open && self.network == network && bytes.Equal(self.directoryGenesis, directoryGenesis)
	self.stateLock.Unlock()
	switch {
	case !hold:
		self.openEnded()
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
		opened := self.currentStoreOpening()
		err := self.openStore(*networkId, network)
		opened()
		self.stateLock.Lock()
		self.openErr = err
		self.stateLock.Unlock()
		if err != nil {
			self.retryOpen(err)
		} else {
			self.openEnded()
			// a component that found no store to use as it attached, the daemon's key client, attaches again
			self.sidecar.wake()
		}
	}
	if confined {
		return
	}
	// an imported store whose move is recorded closes here and opens as that move's source right after
	self.syncRestored()
	self.syncSource()
	// Restore the island's evs/store listing and resume any unacknowledged hand-offs. A registration that cannot
	// be made yet is tried at the next reconcile.
	self.sidecar.islandPairings().syncListen()
}

// The store this device holds did not open: the status says why, and it is tried again after OpenRetryInterval, for as
// long as this device holds it. The next limits answer is a refresh interval away, and never comes to a device that is
// off the network, while a full disk has room again as soon as a person makes some.
func (self *storageComponent) retryOpen(err error) {
	reason := StorageNotOpenAgain
	if errors.Is(err, ErrStorageDiskFull) || storeDiskFull(err) {
		reason = StorageNotOpenDiskFull
	}
	interval := self.sidecar.storageOpenRetryInterval()
	held, said := false, false
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || self.networkId == nil {
			return
		}
		held, said = true, self.notOpenSaid == err.Error()
		self.notOpen, self.notOpenSaid = reason, err.Error()
		if self.stopRetry != nil {
			self.stopRetry()
		}
		self.stopRetry = self.sidecar.clock.AfterFunc(interval, self.reconcile)
		if self.removeNotOpen == nil {
			self.removeNotOpen = self.sidecar.RegisterStorageStatusSource("not_open", func(state *SidecarStorageState) {
				if state.HolderId != nil && !state.HolderThis {
					// the store this device gave to the holder, and opens for the rest of what it held: it says nothing of
					// the holder's, which is the network's
					return
				}
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				state.NotOpen = self.notOpen
			})
		}
	}()
	if !held {
		// locked or closed meanwhile
		return
	}
	if !said {
		self.sidecar.log.Warningf("[storage]the store did not open, and is tried again each %s: %s", interval, err)
	}
	self.sidecar.StorageChanged()
}

// The held store opened, or this device holds none: no try waits, and the status says nothing of it.
func (self *storageComponent) openEnded() {
	self.stateLock.Lock()
	remove, stop := self.removeNotOpen, self.stopRetry
	self.removeNotOpen, self.stopRetry = nil, nil
	self.notOpen, self.notOpenSaid = "", ""
	self.stateLock.Unlock()
	if stop != nil {
		stop()
	}
	if remove != nil {
		remove()
	}
}

// The island's log stands, which names the devices this one is paired with. A start opens the store before that, reads
// no pairing and lists nothing, and the next limits answer is a refresh interval away: until then a peer that unpaired
// this device while its app was closed could not tell it, and its app would show it paired. The listing asks the
// platform, so it is made off the follower's goroutine.
func (self *storageComponent) followerStanding() {
	self.stateLock.Lock()
	open := !self.closed && self.networkId != nil && self.service != nil
	self.stateLock.Unlock()
	if open {
		go self.sidecar.islandPairings().syncListen()
	}
}

var _ SidecarClockComponent = (*storageComponent)(nil)

// Reads the wall clock again after a sleep or a clock step (SidecarClockComponent; core_clock_check.go): the pairing
// window the device slept past ends now, and its island is listed no longer.
func (self *storageComponent) CheckClock() {
	self.sidecar.checkIslandPairingClock()
}

// Sets D-PROTO-25's restricted sessions by the mode: on for Community's island and network modes, off for hosted,
// which every unknown mode reads as (StorageMode). Nothing where the Sidecar has no switch.
func (self *storageComponent) applyRestrictedSessions() {
	if self.restrictedSessions == nil {
		return
	}
	self.restrictedSessions(self.sidecar.StorageMode() != StorageModeHosted)
}

// Whether this device holds a store its network uses, and whether it is the network store: the current one, or after an
// upgrade the local one its clients use until the move to the hosted store completes, or one that is still being merged
// into the hosted store, or that waits for that (storage_second_joined.go). A store another device holds moves into this one from the move's own start, never by its
// designation alone, and one that left goes on answering where it went (storage_migrate_whole_across.go). An app host's
// role answers errStorageAppHostNetworkStore where the network store would be its own for good: its island on the way to
// another device stays open (givesIsland), and so does the store that the person chose to have there (StoreHere).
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
	if err != nil {
		return false, false, err
	}
	inUse, deviceId := self.sidecar.storageKeptInUse(record), self.sidecar.committedDeviceId()
	if arriving := record.arrivingAt(identity); arriving != nil {
		if self.sidecar.StorageMode() != StorageModeIsland {
			// the store that a move is bringing the network's store into stays open to its end
			mode, own = arriving.Mode, true
		}
	} else if mode == StorageModeNetwork && deviceId != nil && inUse.Mode == StorageModeNetwork && inUse.HolderId != nil {
		// the store in use says whose it is, whatever device the log names since
		own = *inUse.HolderId == *deviceId
		if !own && record.StoreLeft {
			return true, true, nil
		}
	}
	switch {
	case !own && record.StoreMerge != nil && record.StoreMerge.keepsHomeOpen():
		// its clients use the hosted store already, and what it holds is still being brought there
		return true, record.StoreMerge.Network, nil
	case !own:
		if island, brought := self.sidecar.storageIslandBrought(); brought {
			// it joined the network's store before that moved to our servers, and brings its own there now
			return true, island.Mode == StorageModeNetwork, nil
		}
		return false, false, nil
	case mode == StorageModeNetwork && self.appHost && !record.StoreHere && !self.sidecar.givesIsland(record):
		return false, false, errStorageAppHostNetworkStore
	}
	return true, mode == StorageModeNetwork, nil
}

// The Genesis digest naming the directory of the store this device's clients use, or of the one arriving here, nil for
// store/<network_id>/.
func (self *storageComponent) currentDirectoryGenesis() []byte {
	record, err := self.sidecar.storageStateRecord()
	if err != nil {
		return nil
	}
	if arriving := record.arrivingAt(self.sidecar.currentIdentity()); arriving != nil {
		return record.storeDirectoryGenesis(arriving.GenesisSha256)
	}
	inUse, identity := self.sidecar.storageKeptInUse(record), self.sidecar.currentIdentity()
	if identity != nil && (inUse.HolderId == nil || *inUse.HolderId != identity.SidecarId) {
		if island, brought := self.sidecar.storageIslandBrought(); brought {
			// the store held here is not the one in use
			return record.storeDirectoryGenesis(island.GenesisSha256)
		}
	}
	return record.storeDirectoryGenesis(inUse.GenesisSha256)
}

// Opens store/<network_id>/, or the restored store in use at its own directory, with the person's cap, holding the
// instance for the network store but on an app host, which sleeps with its app. A host with no engines refuses.
func (self *storageComponent) openStore(networkId Id, network bool) error {
	keeper := self.keeper()
	if keeper == nil {
		return errStorageNoEngines
	}
	if volume, confined := self.fs.(storageIndexerVolume); confined && (!network || !volume.indexerHolds(networkId)) {
		return ErrStorageStoreUnreachable
	}
	record, err := self.sidecar.storageStateRecord()
	if err != nil {
		return err
	}
	if network && self.appHost && !record.StoreHere && !self.sidecar.givesIsland(record) {
		return errStorageAppHostNetworkStore
	}
	directoryGenesis, placeId := self.currentDirectoryGenesis(), Id{}
	if len(directoryGenesis) == 0 {
		// a store at a directory of its own is found by its Genesis, and every other by its place
		if placeId, err = self.openingPlace(context.Background(), networkId, network); err != nil {
			return err
		}
	}
	takeOverId, err := self.sidecar.storageTakeOverAt(record, directoryGenesis)
	if err != nil {
		return err
	}
	settings := *self.sidecar.storageSettings()
	settings.CapByteCount = record.capByteCount(self.sidecar.storageSettings())
	service, err := keeper.OpenHeld(context.Background(), &StorageHeldArgs{
		NetworkId: networkId, PlaceId: placeId, GenesisSha256: directoryGenesis, Settings: &settings, AppHost: self.appHost,
		Network: network, TakeOverId: takeOverId, SupportLog: self.openSupportLog(), Host: storageHeldHost{sidecar: self.sidecar},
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
	if network && !self.appHost && self.sidecar.instance != nil {
		releaseHold = self.sidecar.instance.Hold()
	}
	removeSource := self.sidecar.RegisterStorageStatusSource("service", func(state *SidecarStorageState) {
		status, err := service.Status()
		if err != nil {
			return
		}
		// A migration can appear in both sources. Keep the larger count whichever source registered first.
		state.Migrations = max(state.Migrations, len(status.Migrations))
		if state.HolderId != nil && !state.HolderThis {
			// this device gave its store to the holder and keeps it open for the rest: its figures are not the holder's,
			// nor does it say whether that one answers
			return
		}
		state.StoreBytes = status.StoreBytes
		state.CapBytes = status.CapBytes
		state.DiskBytes = status.DiskBytes
		state.FreeBytes = status.FreeBytes
		// While this device changes stores, the write queue can have said it of the store it moves to.
		state.Full = state.Full || status.Full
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
	self.directoryGenesis = directoryGenesis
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
	self.followApp()
	self.sidecar.ownStoreOpened()
	// after the store is published, so a report that came while it opened is not lost
	service.HostChanged()
	self.sidecar.StorageChanged()
	// a pass that came before the store, the limits having answered first, found nothing to listen for, and the next
	// is a list interval away
	self.sidecar.storageJoin().signal(false)
	return nil
}

// Opens the store again where service was the one held and nobody here closed it. One that ended soon after it opened is
// tried again as one that did not open, so a program that ends each time isn't started without a break.
func (self *storageComponent) storeEnded(service StorageHeld, openedAt time.Time) {
	if !self.closeHeld(service) {
		return
	}
	self.sidecar.log.Warningf("[storage]the store ended on its own")
	if self.sidecar.clock.Now().Sub(openedAt) < storageReopenMinInterval {
		self.stateLock.Lock()
		self.openErr = ErrStorageStoreUnreachable
		self.stateLock.Unlock()
		self.retryOpen(ErrStorageStoreUnreachable)
	} else {
		self.reconcile()
	}
	self.sidecar.StorageChanged()
}

// The process's support log for the store about to open, nil for none. A store that doesn't open is told there once and
// not at each later try (retryOpen), which would leave the log's room to little else within hours.
func (self *storageComponent) openSupportLog() SupportLogWriter {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.supportLogOfOpen(self.notOpen != "")
}

// The process's support log for a store about to open, nil for none, notOpen saying that an earlier try did not open it.
func (self *storageComponent) supportLogOfOpen(notOpen bool) SupportLogWriter {
	switch {
	case self.sidecar.settings == nil || self.sidecar.settings.SupportLog == nil:
		return nil
	case notOpen:
		return &storageRetrySupportLog{SupportLogWriter: self.sidecar.settings.SupportLog}
	}
	return self.sidecar.settings.SupportLog
}

// The support log of a store that is tried again: all it tells but that it did not open.
type storageRetrySupportLog struct {
	SupportLogWriter
}

// See SupportLogWriter. That the store did not open is on the log from its first try.
func (self *storageRetrySupportLog) Event(code SupportLogCode, fields ...SupportLogField) {
	if code != SupportLogCodeStorageOpenFailed {
		self.SupportLogWriter.Event(code, fields...)
	}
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
	self.directoryGenesis = nil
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
// says. No island open, or one whose Genesis this device has not read, registers nothing and says so. A registration
// that stands stays, its open streams judged again by the store's newest state. One the service ended is made anew, and
// stays held until the new one stands, so that the next pass of the join tries again (followPairingListen).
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
	ended := listener
	switch {
	case listener == nil:
	case listener.ended():
		listener.Close()
	default:
		listener.StoreChanged()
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
	if ctx.Err() != nil || self.service != service || self.pairingListener != ended {
		// the store closed, or another call registered first
		self.stateLock.Unlock()
		listener.Close()
		return nil
	}
	self.pairingListener = listener
	self.stateLock.Unlock()
	go self.watchPairingListen(listener)
	return nil
}

// Wakes the join's pass once the service ended listener, the island's registration: nothing else would list the island
// again before the next limits answer, a refresh interval away.
func (self *storageComponent) watchPairingListen(listener *StorageListener) {
	<-listener.served
	held := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.pairingListener == listener
	}()
	if held {
		self.sidecar.storageJoin().signal(false)
	}
}

// At each pass of the join, which every entry of the island's log wakes (storage_join.go): the streams open to the
// island are judged by its newest state, as the network store's are, so a device that was unpaired or an agent that was
// revoked keeps none; and a registration the service ended is made anew, off the pass's goroutine.
func (self *storageComponent) followPairingListen() {
	listener, relists := func() (*StorageListener, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		listener := self.pairingListener
		if listener == nil || !listener.ended() {
			return listener, false
		}
		relists := !self.relisting
		self.relisting = true
		return nil, relists
	}()
	if listener != nil {
		listener.StoreChanged()
	}
	if relists {
		go self.relistPairing()
	}
}

// Lists the island again after its registration ended. A listing that does not stand is tried again from
// ListenRetryInterval on, doubling to HolderRetryInterval, as the network store's is.
func (self *storageComponent) relistPairing() {
	err := self.sidecar.islandPairings().syncListen()
	settings, device := self.sidecar.storageJoinSettings()
	join := self.sidecar.storageJoin()
	first := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.relisting = false
		if self.stopRelist != nil {
			self.stopRelist()
			self.stopRelist = nil
		}
		if err == nil || self.closed || self.networkId == nil {
			self.relistRetry = 0
			return false
		}
		first := self.relistRetry == 0
		self.relistRetry = storageListenRetry(self.relistRetry, settings, device)
		self.stopRelist = clockOrReal(self.sidecar.clock).AfterFunc(self.relistRetry, func() {
			join.signal(false)
		})
		return first
	}()
	if first {
		self.sidecar.log.Infof("[storage]the island is not listed for its devices again yet: %s", err)
	}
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
