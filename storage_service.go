//go:build !sidecar_http && !ios_extension

// The storage service (D-CORE-21's engine half, D-REPO-10; §5.4's storage component, §11.13.1's runs row; owner
// decision 816): one store's service on one directory. It fills the local backend's ServiceHost, hands it to the
// host's SidecarStorageEngines for evs and gkm, mounts the log core's routes beside them, and serves them over the
// StoreOpen stream (storage_stream.go), in process to its own Sidecar and, from M5, over evs/store.
//
//	open      OpenStorageService runs after Unlock, before the first client generation attaches. The backend takes
//	          the store's lock, checks its format and sweeps the temp files a crash left (storage_backend.go), writing
//	          its support events to the process's support log with no field (QD-1693); the in-process memory starts
//	          empty with its push sequence above the store's ceiling, so every soft state rebuilds as hosted evs's
//	          does after a Redis loss (heads from head/, leases at their holders' renewal; §11.10); then the host's
//	          hook resumes migrate/'s records (§11.12) before anything is served
//	host      the ServiceHost is the backend's Blobs, the memory as Redis, the store's tasks, quota, hint router (its
//	          Push), metrics, gates and clock check, and the store's authenticator, which judges each caller by the
//	          StoragePeer its stream carries (storage_auth.go). The engines' hook may set Budget (the local write
//	          order) before it builds them. ClockCheck is the deletion view, so a job deletes only while the step
//	          check is sure, and RequestClockCheck the request view, so a push lands on a device whose clock stepped or
//	          that no time daemon keeps
//	hints     the hint router takes its limits from Settings.Hints and ListenStreamCount (StorageHintRouterSettingsOf)
//	          unless Tuning.Hints gives its own. Its team is the log's (§6.8's Local stores): the log core's sequencer
//	          gives it each landed entry's position (LogLanded), and at open the store's tip, so a restarted holder's
//	          first resets carry where the log stands; a log not yet readable, mid-adoption say, gives none until its
//	          next entry lands
//	routes    /evs/v1/ to evs and /gkm/ to gkm, each StorageRouteScoped; /network/config/ and /sidecar/signing-key/ to
//	          the log core's ConfigLogRoutes, StorageRoutePreAdmission; /evs/v1/store/status to the service (storage_service_status.go);
//	          /evs/v1/store/objects and /evs/v1/store/object/ to evs, a local store's own routes, which evs serves an
//	          Owner's consented device alone (§11.12's store row; evsservice/store_objects.go); and whatever the Sidecar
//	          mounts with Mount, its pairing route and remote mail among them, never the keyless service's. Any other
//	          /evs/v1/store/ path, and every path no route names, is 404. A route's access says which classes of peer
//	          reach it; the holder's own sidecar, in process, reaches every route, and each engine and the log still
//	          judge it as they judge any caller. Authorization and Cookie are stripped: a held store reads no token
//	ticks     api appends no tick to a log it does not hold, so the ticks are the holder's (storage_log_tick.go): the ends of recovery windows, and the ephemeral
//	          admissions whose clients api shows gone (ClientsGone), jobs of the store's queue that each landed entry
//	          and each opening schedule
//	gate      nothing raises {acl_}v here as api's script does for a hosted log, so evs's gate, which gkm, the
//	          authenticator and the classifier judge by too, follows the log from the sequencer: an append answers, and
//	          its hint goes out, once the gate holds its entry (storageServiceStates.follow), and not at the gate's poll, so a repo works for the request that
//	          follows its RepoCreate, and a device is out of the store when its SidecarRevoke is confirmed. The wait ends
//	          at GateFollowTimeout, with the request and with the service. A gate that still judges by an older state
//	          then makes the answer 503 unavailable with the entry's position (awaitGate): the entry stands, the same
//	          statement sent again asks again, and the gate takes the entry at its next load, at the latest at its poll
//	alone     a store its holder restored from an export with no other device left (storage_recover_alone.go) serves
//	          that device alone until its log holds nobody else; one whose restore did not finish does not open
//	second    a second store, while a migration runs, opens at StorageStoreDirectoryName(networkId, genesisSha256),
//	          beside the current store at StorageStoreDirectoryName(networkId, nil), each with its own lock and state
//	place     a device that starts a storage beside the one an old device left here opens it at a place of its own
//	          (PlaceId, storePlaceName), and never the old one
//	close     Close stops taking streams, lets each request in flight end, a push committing or failing by its head
//	          CAS, drains and closes the engines, ends the tasks and the memory, and closes the backend, every write of
//	          which was synced as it landed
//	app host  an app's store runs its jobs only while the app is open: AppHost starts with the tasks paused, and the
//	          host calls SetAppOpen at each foreground and background (§11.13.1's work row)
//
// The service is keyless (I-1): it opens no repo key, and its files are evs's ciphertext as their writers sealed them.
// The barriers storage_service.open.after and storage_service.close.before and .after are keyed by the store's
// directory name. Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A call on a closed service.
var ErrStorageServiceClosed = errors.New("storage service closed")

// Which peers reach a mounted route (STORAGE-814 section 3). The holder's own sidecar, in process, reaches every one.
type StorageRouteAccess int

const (
	// evs and gkm: a peer the store admits, and an unadmitted client, whose authenticator gives it its own member's
	// recovery wraps at gkm alone; every scope is the engines' to check.
	StorageRouteScoped StorageRouteAccess = iota + 1
	// The log's routes, including the paired joiner's projection and own signed admission only, and the projection alone
	// for a device the store left.
	StorageRoutePreAdmission
	// POST /evs/v1/store/pair: any client of the network, a paired device's unpair and reach included.
	StorageRoutePairing
	// /mail/v1/remote/ on the mail receiver's island: a device paired with it.
	StorageRoutePairedMail
	// POST /evs/v1/store/migrate: a peer the store admits, which the Sidecar's route then judges a migration's driver
	// (storage_migrate_remote.go).
	StorageRouteDriver
)

// Whether a peer of class reaches a route of this access.
func (self StorageRouteAccess) allows(class StoragePeerClass) bool {
	switch self {
	case StorageRouteScoped:
		return class == StoragePeerAdmitted || class == StoragePeerUnadmitted || class == StoragePeerAgentsVault
	case StorageRoutePreAdmission:
		return class == StoragePeerAdmitted || class == StoragePeerUnadmitted || class == StoragePeerJoining || class == StoragePeerLeft
	case StorageRoutePairing:
		return class == StoragePeerAdmitted || class == StoragePeerUnadmitted || class == StoragePeerMemberDevice || class == StoragePeerPaired ||
			class == StoragePeerLeft
	case StorageRoutePairedMail:
		return class == StoragePeerPaired
	case StorageRouteDriver:
		return class == StoragePeerAdmitted
	}
	return false
}

// The service's own routes, and the store routes it gives evs.
const (
	StorageStoreRoutePrefix = "/evs/v1/store/"
	StorageStatusRoute      = "/evs/v1/store/status"
	// GET /evs/v1/store/objects?after=<key> and GET /evs/v1/store/object/<key>: evs's on a local store (§11.12's store
	// row), an export's reads of a store another device holds.
	StorageStoreObjectsRoute      = "/evs/v1/store/objects"
	StorageStoreObjectRoutePrefix = "/evs/v1/store/object/"
)

// A store's directory under <state>/store/ (§5.4, §11.13.1's layout row): the network id for its current store, and
// <network_id>-<g8> for a second store, g8 the hex of the first 8 bytes of that store's Genesis's SHA-256. A digest
// shorter than 8 bytes names the current store.
func StorageStoreDirectoryName(networkId Id, genesisSha256 []byte) string {
	if len(genesisSha256) < 8 {
		return networkId.String()
	}
	return networkId.String() + "-" + hex.EncodeToString(genesisSha256[:8])
}

// What the service's parts are tuned by, each nil for its defaults. Storage settings the service sets over them: the
// memory's MemoryByteCount from SidecarStorageSettings.MemoryByteCount.
type StorageServiceTuning struct {
	Backend *StorageBackendSettings
	Memory  *StorageMemorySettings
	Tasks   *StorageTasksSettings
	Quota   *StorageQuotaSettings
	// The hint router's settings whole; nil takes them from the storage settings (StorageHintRouterSettingsOf).
	Hints *StorageHintRouterSettings
	// The gates' settings whole; nil takes format 2 from the storage settings (StorageGatesSettingsOf).
	Gates *StorageGatesSettings
	Clock *StorageClockSettings
	// The cap's sampling and recount; its CapByteCount and ReserveByteCount come from the storage settings.
	Cap       *StorageCapSettings
	Auth      *StorageAuthSettings
	Metrics   *StorageMetricsSettings
	Sequencer *ConfigSequencerSettings
	LogRoutes *ConfigLogRouteSettings
	// The ticks the holder appends to its log (storage_log_tick.go).
	LogTicks *StorageLogTickSettings
	// An export's limits (storage_export_manifest.go).
	Export *StorageExportSettings
	// The largest hints frame a reader takes: 64 KiB, far past a reset part's 48 versions or a hint's 256 B.
	HintFrameMaxByteCount int
	// 10 s, §8.9's target for a gate and past the one FailureBackoff (5 s) a gate asked before the log's first entry waits
	// out: how long an append to the log waits for the store's gate to hold its entry before it answers. Zero is the default.
	GateFollowTimeout time.Duration
}

// The defaults.
func DefaultStorageServiceTuning() *StorageServiceTuning {
	return &StorageServiceTuning{HintFrameMaxByteCount: 64 * 1024, GateFollowTimeout: 10 * time.Second}
}

// What OpenStorageService opens.
type StorageServiceArgs struct {
	// The store's network. Required.
	NetworkId Id
	// nil for the network's current store; for a second store while a migration runs, the SHA-256 of that store's
	// Genesis, which names its directory.
	GenesisSha256 []byte
	// Where the current store is (storePlaceName), zero for the network's first place. Not with GenesisSha256.
	PlaceId Id
	// The disk: nil is this system's under StateDirectory/store/ (SidecarConnectSettings.StorageFs).
	Fs StorageFs
	// <state>, read only when Fs is nil.
	StateDirectory string
	// ServiceHost.TemporaryDirectory.
	TemporaryDirectory string
	// The host's engines. Required.
	Engines SidecarStorageEngines
	// §5.4's Storage settings; nil for the defaults.
	Settings *SidecarStorageSettings
	// An app's or a browser's store, whose jobs run only while the app is open (SetAppOpen); a daemon's runs always.
	AppHost bool
	// nil is real time.
	Clock Clock
	// nil is this OS's.
	OsClock StorageOsClock
	// api's last answer to GET /sidecar/limits; nil has answered nothing.
	Limits StorageLimitsSource
	// Where the log asks for a key its rows name by hash that no entry it holds carried, as after a log that came here
	// from its retention point (ConfigSequencerSettings.SigningKeyFetcher); nil for none.
	SigningKeys SigningKeyFetcher
	// The person's cap from §5.9's storage.state, which takes precedence over Settings.CapByteCount; nil for none
	// chosen there.
	StateCapByteCount *int64
	// The store's verified state, which peers are classified by; nil is the evs engine's GateCache.
	States AclContractStateSource
	// Whether a state makes this store the network store; nil reads every store as an island (storage_peer.go).
	NetworkStore func(state *ConfigState) bool
	// This device's id, the only one an upload of its own log run is taken for when the store waits for its log after
	// a restore (ConfigLogRouteSettings.HolderId). Nil takes none from inside the process.
	HolderId func() Id
	// The whole move to a device that the person started here and that waits for the log to go there
	// (ConfigLogRouteSettings.HandoffTo); nil hands the log to nobody.
	HandoffTo func(ctx context.Context, holderId Id) (migrationId Id, err error)
	// api's word on whether the hosted store has the log of that Genesis, asked before the store's first append since it
	// opened (ConfigSequencerHooks.Hosted); nil asks nothing.
	HostedLog func(ctx context.Context, genesisSha256 []byte) (ConfigHostedLog, error)
	// Which of repoIds the hosted store has in use, asked once the log is there and before the store serves by it. Nil
	// asks nothing (storage_service_moved.go).
	HostedRepos func(ctx context.Context, configRepoId Id, repoIds []Id) (map[Id]bool, error)
	// The holder's own current designation and api's word on this joining client. Missing refuses.
	verifyPairedJoin func(context.Context, *StoragePeer) bool
	// api's word on whether an ephemeral sidecar's clients are gone, which a reap asks (storage_log_tick.go); nil reaps
	// none.
	ClientsGone StorageLogClientsGone
	// Told once a restored store's lock-down ended (storage_recover_alone.go), before the log lets go of the entry that ended
	// it, so it answers at once and asks the store nothing. Nil tells nobody.
	AloneEnded func()
	// Resumes migrate/'s records (§11.12), after the store opens and before it serves; nil resumes nothing.
	ResumeMigrations func(ctx context.Context, service *StorageService) error
	// Hears each entry the store's log took, after its hints; nil for none.
	landed func()
	// Hears that the store's log stopped for the device it names the store indexer (ConfigLogRoutes.PostConfigRelease);
	// nil for none.
	released func()
	// Where the tasks log a failed run; nil is the leg's default.
	Log Logger
	// The process's support log, SidecarSettings.SupportLog (DESIGN-COMPUTE §28.7, QD-1693), which the store's backend
	// writes its field-free events to: an open that fails, a full recovery scan, a directory sync that fails. None names
	// a path, a key or an error's text. It takes the place of Tuning.Backend's; nil leaves that, which is none by default.
	SupportLog SupportLogWriter
	// nil for the defaults.
	Tuning *StorageServiceTuning
}

// A mounted route: an exact path, or a prefix ending in /.
type storageRoute struct {
	pattern string
	access  StorageRouteAccess
	handler http.Handler
	// the engine behind it, whose readiness gates it; nil for none
	engine HttpEngine
}

// The service's view of the store's verified state, set once the engines give one.
type storageServiceStates struct {
	source atomic.Pointer[AclContractStateSource]
	// the newest entry confirmed while the source held no state: a load that began before it may still give an older one
	floor atomic.Uint64
}

// The store's verified state from the engines' source, AclGateUnknown until they give one, and AclGateNotLoaded for one
// older than what was confirmed.
func (self *storageServiceStates) State(networkId Id) (*AclGateSnapshot, AclGateStatus) {
	source := self.source.Load()
	if source == nil {
		return nil, AclGateUnknown
	}
	snapshot, status := (*source).State(networkId)
	if status == AclGateLoaded && snapshot.Pin.GetVersion() < self.floor.Load() {
		return nil, AclGateNotLoaded
	}
	return snapshot, status
}

// Asks the engines' source for a load, and does nothing until they give one.
func (self *storageServiceStates) Changed(networkId Id) {
	if source := self.source.Load(); source != nil {
		(*source).Changed(networkId)
	}
}

// Whether the engines' source judges by version, or has none to ask.
func (self *storageServiceStates) holds(networkId Id, version uint64) bool {
	source := self.source.Load()
	if source == nil {
		return true
	}
	snapshot, status := (*source).State(networkId)
	return status == AclGateLoaded && version <= snapshot.Pin.GetVersion()
}

// Has the engines' source load the log up to version, and waits until it holds that, at most timeout and no longer than
// ctx. A held store has no api whose events would wake its gate, which by itself would load again only at its poll,
// minutes later: until then the device that has just filed a repo's RepoCreate, or base 1, would be refused that repo by
// its own store. False where the source holds less at the end: the entry stands all the same, and the source goes on
// loading. A source that says nothing of its loads is asked and not waited for. Only the store's holder runs this, over
// its own disk: a device whose store another one holds waits for the append's answer and for nothing more.
func (self *storageServiceStates) follow(ctx context.Context, networkId Id, version uint64, clock Clock, timeout time.Duration) bool {
	source := self.source.Load()
	if source == nil {
		return true
	}
	installs, ok := (*source).(interface {
		AddInstallCallback(callback AclGateInstallFunction) (remove func())
	})
	if !ok {
		(*source).Changed(networkId)
		return true
	}
	installed := make(chan struct{}, 1)
	remove := installs.AddInstallCallback(func(Id, *AclGateSnapshot) {
		select {
		case installed <- struct{}{}:
		default:
		}
	})
	defer remove()
	(*source).Changed(networkId)
	if self.holds(networkId, version) {
		return true
	}
	late := ClockAfterAt(clock, clock.Now().Add(timeout))
	for !self.holds(networkId, version) {
		select {
		case <-installed:
		case <-late:
			return self.holds(networkId, version)
		case <-ctx.Done():
			return self.holds(networkId, version)
		}
	}
	return true
}

// One store's service. See the file header.
type StorageService struct {
	// A measured guest must re-establish the same live volume for every request.
	volume    storageIndexerVolume
	networkId Id
	directory string
	settings  *SidecarStorageSettings
	tuning    *StorageServiceTuning
	clock     Clock
	log       Logger

	ctx    context.Context
	cancel context.CancelFunc

	backend    *StorageBackend
	memory     *StorageMemory
	tasks      *StorageTasks
	quota      *StorageQuota
	hints      *StorageHintRouter
	gates      *StorageGates
	clockCheck *StorageClockCheck
	metrics    *StorageMetrics
	states     *storageServiceStates
	// the entry whose landing waited for the gate in vain: its answer doesn't wait a second time. The log's writer's,
	// one at a time (ConfigSequencer)
	gateBehind uint64
	// whether the log went on at the hosted store, and when this store last read it there (storage_service_hosted.go)
	logAtHostedLock sync.Mutex
	logAtHosted     atomic.Bool
	hostedHeardAt   atomic.Pointer[time.Time]
	// which repos are there all the same, nil until that was answered (storage_service_moved.go)
	hostedRepos func(ctx context.Context, configRepoId Id, repoIds []Id) (map[Id]bool, error)
	movedRepos  atomic.Pointer[map[Id]bool]
	// woken when it went there while the store is open, and when this device connected
	hostedWake chan struct{}
	// closed while the store's storage is merged into the hosted store (storage_merge_gate.go)
	writes storageWriteGate
	// closed once every repo moved to the hosted store (storage_service_new_repos.go)
	newRepos   storageNewRepos
	classifier *StoragePeerClassifier
	auth       *StorageAuthenticator
	sequencer  *ConfigSequencer
	logRoutes  *ConfigLogRoutes
	logTicks   *StorageLogTicks
	// the lock-down of a store its holder restored alone (storage_recover_alone.go), nil for none
	alone *storageAloneLock
	host  *ServiceHost
	evs   HttpEngine
	gkm   HttpEngine

	server   *http.Server
	listener *storageStreamListener
	served   chan struct{}

	cap *StorageCap

	// what its keeper's Push asks api through (storage_held_local.go), nil for none
	wake *StorageWake

	routesLock sync.RWMutex
	routes     []*storageRoute

	stateLock sync.Mutex
	closed    bool
	streams   sync.WaitGroup
	// the purge turned on and the pass that deletes what observing kept is not queued yet
	purgeTurnOnOwed bool
	migrations      map[Id]*storageServiceMigration
	landed          func()
	// the runs of a store removal's last step under way, which the log takes no naming of a store indexer beside
	namingHolds atomic.Int32
	closeOnce   sync.Once
	closeErr    error
}

// Opens the store and its service. See the file header.
func OpenStorageService(args *StorageServiceArgs) (*StorageService, error) {
	if args == nil || args.NetworkId == (Id{}) || args.Engines == nil {
		return nil, errors.New("storage service: a network and its engines are required")
	}
	if len(args.GenesisSha256) != 0 && len(args.GenesisSha256) != 32 {
		return nil, errors.New("storage service: a second store's genesis digest is a SHA-256")
	}
	if len(args.GenesisSha256) != 0 && args.PlaceId != (Id{}) {
		return nil, errors.New("storage service: a second store has its genesis digest's place alone")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultSidecarStorageSettings()
	}
	if settings.CapByteCount < 0 || settings.ReserveByteCount <= 0 || settings.MemoryByteCount <= 0 ||
		settings.StreamCount <= 0 || settings.StreamIdleTimeout <= 0 || settings.ListenStreamCount <= 0 {
		return nil, errors.New("storage service: settings out of range")
	}
	tuning := args.Tuning
	if tuning == nil {
		tuning = DefaultStorageServiceTuning()
	}
	if tuning.HintFrameMaxByteCount <= 0 {
		return nil, errors.New("storage service: no room for a hints frame")
	}
	storageFs := args.Fs
	if storageFs == nil {
		if args.StateDirectory == "" {
			return nil, errors.New("storage service: no disk and no state directory")
		}
		var err error
		storageFs, err = NewStorageOsFs(args.StateDirectory + "/" + storeTreeName)
		if err != nil {
			return nil, err
		}
	}
	clock := clockOrReal(args.Clock)
	directory := StorageStoreDirectoryName(args.NetworkId, args.GenesisSha256)
	if args.PlaceId != (Id{}) {
		directory = storePlaceName(args.NetworkId, args.PlaceId)
	}
	ctx, cancel := context.WithCancel(context.Background())
	volume, _ := storageFs.(storageIndexerVolume)
	if volume != nil && (len(args.GenesisSha256) != 0 || args.PlaceId != (Id{}) || args.AppHost || !volume.indexerHolds(args.NetworkId)) {
		cancel()
		return nil, ErrStorageStoreUnreachable
	}
	self := &StorageService{
		volume:     volume,
		networkId:  args.NetworkId,
		directory:  directory,
		settings:   settings,
		tuning:     tuning,
		clock:      clock,
		log:        loggerOrDefault(args.Log),
		ctx:        ctx,
		cancel:     cancel,
		states:     &storageServiceStates{},
		migrations: map[Id]*storageServiceMigration{},
		landed:     args.landed,
	}
	if err := self.open(args, storageFs); err != nil {
		self.closeParts()
		cancel()
		return nil, err
	}
	testHookBarrier("storage_service.open.after", directory)
	return self, nil
}

// Opens every part, in the order the file header gives.
func (self *StorageService) open(args *StorageServiceArgs, storageFs StorageFs) error {
	tuning := self.tuning
	backendSettings := DefaultStorageBackendSettings()
	if tuning.Backend != nil {
		copied := *tuning.Backend
		backendSettings = &copied
	}
	if args.SupportLog != nil {
		backendSettings.SupportLog = args.SupportLog
	}
	var err error
	self.backend, err = OpenStorageBackend(storageFs, self.directory, self.clock, backendSettings)
	if err != nil {
		return err
	}
	// before anything reads or serves the store: a half restored one fails the open
	self.alone, err = openStorageAloneLock(self.ctx, self.backend, self.networkId, self.clock, args.Log)
	if self.alone != nil {
		self.alone.ended = args.AloneEnded
	}
	if err != nil {
		return err
	}
	capSettings := DefaultStorageCapSettings()
	if tuning.Cap != nil {
		copied := *tuning.Cap
		capSettings = &copied
	}
	capSettings.CapByteCount = self.settings.CapByteCount
	if args.StateCapByteCount != nil {
		capSettings.CapByteCount = *args.StateCapByteCount
	}
	capSettings.ReserveByteCount = self.settings.ReserveByteCount
	self.cap, err = NewStorageCap(&StorageCapArgs{Store: self.backend, Clock: self.clock, Limits: args.Limits, Settings: capSettings})
	if err != nil {
		return err
	}
	memorySettings := DefaultStorageMemorySettings()
	if tuning.Memory != nil {
		copied := *tuning.Memory
		memorySettings = &copied
	}
	memorySettings.MemoryByteCount = self.settings.MemoryByteCount
	self.memory, err = NewStorageMemory(self.ctx, self.clock, self.backend, memorySettings)
	if err != nil {
		return err
	}
	tasksSettings := DefaultStorageTasksSettings()
	if tuning.Tasks != nil {
		copied := *tuning.Tasks
		tasksSettings = &copied
	}
	if tasksSettings.Log == nil {
		tasksSettings.Log = args.Log
	}
	self.tasks = NewStorageTasks(self.ctx, self.clock, tasksSettings)
	if args.AppHost {
		self.tasks.SetInUse(false)
	}
	limits := args.Limits
	if limits == nil {
		limits = storageServiceNoLimits{}
	}
	self.quota = NewStorageQuota(self.networkId, self.clock, limits, self.cap, tuning.Quota)
	if err := self.cap.RegisterRecount(self.ctx, self.tasks); err != nil {
		return err
	}
	self.streams.Add(1)
	go func() {
		defer self.streams.Done()
		self.cap.Run(self.ctx)
	}()
	hintSettings := tuning.Hints
	if hintSettings == nil {
		hintSettings = StorageHintRouterSettingsOf(self.settings)
	}
	self.hints = NewStorageHintRouter(self.clock, hintSettings)
	gateSettings := tuning.Gates
	if gateSettings == nil {
		gateSettings = StorageGatesSettingsOf(self.settings)
	}
	self.gates = NewStorageGates(self.networkId, gateSettings)
	self.clockCheck = NewStorageClockCheck(self.ctx, self.clock, args.OsClock, tuning.Clock)
	self.metrics = NewStorageMetrics(tuning.Metrics)
	if args.States != nil {
		self.states.source.Store(&args.States)
	}
	self.classifier = NewStoragePeerClassifier(self.networkId, self.states, self.clock, &StoragePeerClassifierDeps{NetworkStore: args.NetworkStore})
	self.auth = NewStorageAuthenticator(self.networkId, self.classifier, self.clock, tuning.Auth)
	self.auth.moved, self.hostedRepos = self.movedReposFor, args.HostedRepos
	self.host = &ServiceHost{
		Authenticator:      self.auth,
		Quota:              self.quota,
		Metrics:            self.metrics,
		Tasks:              self.tasks,
		Redis:              self.memory,
		Blobs:              self.backend.BlobStore(),
		ClockCheck:         self.clockCheck.DeletionCheck(),
		RequestClockCheck:  self.clockCheck.RequestCheck(),
		Push:               self.hints,
		Clock:              self.clock,
		Gates:              self.gates,
		Log:                newStorageEngineLogger(self.log),
		TemporaryDirectory: args.TemporaryDirectory,
	}
	evs, gkm, err := args.Engines(self.host)
	if err != nil {
		return fmt.Errorf("storage service: the engines: %w", err)
	}
	if evs == nil || gkm == nil {
		closeStorageEngines(evs, gkm)
		return errors.New("storage service: the host gave no evs or no gkm")
	}
	self.evs, self.gkm = evs, gkm
	if args.States == nil {
		if cached, ok := evs.(interface{ GateCache() *AclGateCache }); ok && cached.GateCache() != nil {
			var source AclContractStateSource = cached.GateCache()
			self.states.source.Store(&source)
		}
	}
	cluster, err := self.backend.BlobStore().Cluster(StorageMetadataClusterId)
	if err != nil {
		return err
	}
	sequencerSettings := DefaultConfigSequencerSettings()
	if tuning.Sequencer != nil {
		copied := *tuning.Sequencer
		sequencerSettings = &copied
	}
	// the store judges a grant's activation as api does (§16.6)
	sequencerSettings.Verifier = ConfigLogSettingsWithSpendCheck(sequencerSettings.Verifier)
	sequencerSettings.Clock = self.clock
	if self.settings.logClock != nil {
		sequencerSettings.Clock = self.settings.logClock
	}
	sequencerSettings.Control = self.backend
	if sequencerSettings.SigningKeyFetcher == nil && args.SigningKeys != nil {
		sequencerSettings.SigningKeyFetcher = func(networkId Id) SigningKeyFetcher { return args.SigningKeys }
	}
	self.sequencer = NewConfigSequencer(cluster, sequencerSettings, &ConfigSequencerHooks{
		Landed: self.logLanded, Took: self.logLanded,
		Answered: func(ctx context.Context, networkId Id, pin *bridge.AuthPin, state *ConfigState, base bool) error {
			return self.awaitGate(ctx, pin.GetVersion())
		},
		CheckStatement: self.checkStatement,
		Hosted:         self.hostedLogAnswer(args.HostedLog),
	})
	self.hostedWake = make(chan struct{}, 1)
	if _, moved, err := self.HostedLogMove(self.ctx); err != nil {
		return fmt.Errorf("storage service: where the log is: %w", err)
	} else {
		self.logAtHosted.Store(moved)
	}
	self.logTicks = NewStorageLogTicks(self.ctx, &StorageLogTicksArgs{
		Sequencer: self.sequencer, NetworkId: self.networkId, Tasks: self.tasks, Clock: self.clock, LogClock: sequencerSettings.Clock,
		ClientsGone: args.ClientsGone, Activates: self.alone.activates, Log: self.log, Settings: tuning.LogTicks,
	})
	// the file header's hints: the store's tip, which no stream is open yet to hear as a hint
	if tip, err := self.sequencer.Tip(self.ctx, self.networkId); err == nil && tip != nil {
		self.hints.HintTeam(tip.GetVersion(), uint32(protocol.MessageType_AUTHORITY_HEAD_CHANGED))
	}
	logRouteSettings := DefaultConfigLogRouteSettings()
	if tuning.LogRoutes != nil {
		copied := *tuning.LogRoutes
		logRouteSettings = &copied
	}
	logRouteSettings.HolderId = args.HolderId
	logRouteSettings.HandoffTo = args.HandoffTo
	self.logRoutes = NewConfigLogRoutes(self.sequencer, self.networkId, logRouteSettings)
	self.logRoutes.verifyPairedJoin = args.verifyPairedJoin
	self.logRoutes.released = args.released
	evsHandler := evs.Handler()
	self.routes = []*storageRoute{
		{pattern: "/evs/v1/", access: StorageRouteScoped, handler: evsHandler, engine: evs},
		{pattern: "/gkm/", access: StorageRouteScoped, handler: gkm.Handler(), engine: gkm},
		{pattern: "/network/config/", access: StorageRoutePreAdmission, handler: self.logRoutes},
		{pattern: storageSigningKeyRoutePrefix, access: StorageRoutePreAdmission, handler: self.logRoutes},
		{pattern: StorageStoreRoutePrefix, access: StorageRouteScoped, handler: http.NotFoundHandler()},
		{pattern: StorageStatusRoute, access: StorageRouteScoped, handler: http.HandlerFunc(self.serveStatus)},
		// §11.12's store row: evs's own on a local store, which it refuses but to an Owner's consented device
		{pattern: StorageStoreObjectsRoute, access: StorageRouteScoped, handler: evsHandler, engine: evs},
		{pattern: StorageStoreObjectRoutePrefix, access: StorageRouteScoped, handler: evsHandler, engine: evs},
	}
	if args.ResumeMigrations != nil {
		if err := args.ResumeMigrations(self.ctx, self); err != nil {
			return fmt.Errorf("storage service: resuming migrations: %w", err)
		}
	}
	if self.alone.isOn() {
		// the entry that ended the lock-down landed and a kill kept its record
		state, err := self.sequencer.State(self.ctx, self.networkId)
		if err != nil {
			return fmt.Errorf("storage service: a restored store's log: %w", err)
		}
		self.alone.settle(self.ctx, state)
	}
	self.logTicks.Start()
	self.startServer()
	return nil
}

// Closes both engines, gkm first, since it reads evs's gate.
func closeStorageEngines(evs HttpEngine, gkm HttpEngine) {
	if gkm != nil {
		gkm.Close()
	}
	if evs != nil {
		evs.Close()
	}
}

// Has the log refuse each naming of a store indexer until release, for the holder that reads the log and ends the store on
// what it read (storage_migrate_keep.go): one that landed between the two would name a device and leave it no store. The
// log checks a statement and lands it under the lock it is read under, so a read after this holds each one that passed.
func (self *StorageService) holdStoreNamings() (release func()) {
	self.namingHolds.Add(1)
	self.log.Infof("[storage]the network's storage is taken back here: its log takes no naming of a holder meanwhile")
	return sync.OnceFunc(func() { self.namingHolds.Add(-1) })
}

// The held log's CheckStatement hook, for a statement the log does not hold yet (holdStoreNamings).
func (self *StorageService) checkStatement(ctx context.Context, networkId Id, state *ConfigState, signed []byte, verdict ConfigVerdict, timeMs int64) error {
	if networkId == self.networkId && 0 < self.namingHolds.Load() && (&sidecarPendingStatement{signed: signed}).namesStore() {
		return fmt.Errorf("%w: the device that holds the network's storage is taking it back into its own", ErrConfigRule)
	}
	if state == nil {
		return nil
	}
	// what takes an Owner's signature (config_owner.go), as api asks it of the logs it keeps
	return state.CheckOwnerSigned(signed, timeMs)
}

// The held log's Landed and Took hook: the gate holds the entry before the append answers and before any device hears of
// it (the file header), each open window has its timer (storage_log_tick.go), and a lock-down that the entry ends is off.
func (self *StorageService) logLanded(ctx context.Context, networkId Id, pin *bridge.AuthPin, state *ConfigState, entry []byte) {
	// first, so that whoever a hint wakes is judged with the entry
	if !self.followGate(ctx, pin.GetVersion()) {
		self.gateBehind = pin.GetVersion()
		self.log.Warningf("[storage]the store's gate doesn't hold entry %d of its log yet", pin.GetVersion())
	}
	self.hints.LogLanded(ctx, networkId, pin, state, entry)
	self.logTicks.Landed(ctx, networkId, pin, state, entry)
	self.alone.settle(ctx, state)
	if self.landed != nil {
		self.landed()
	}
}

// The store's directory name under <state>/store/.
func (self *StorageService) Directory() string {
	return self.directory
}

// The ServiceHost the engines were built over.
func (self *StorageService) Host() *ServiceHost {
	return self.host
}

// The store's backend, for the migration engine and export.
func (self *StorageService) Backend() *StorageBackend {
	return self.backend
}

// The hint router: its Push, and the streams kind 2 serves.
func (self *StorageService) Push() *StorageHintRouter {
	return self.hints
}

// The store's gate did not come to judge by an entry in time. The entry stands.
var errStorageGateBehind = errors.New("the entry stands, and the store does not judge by it yet")

// Waits until the store's gate holds version: at most GateFollowTimeout, and no longer than the request and the service.
func (self *StorageService) followGate(ctx context.Context, version uint64) bool {
	timeout := self.tuning.GateFollowTimeout
	if timeout <= 0 {
		timeout = DefaultStorageServiceTuning().GateFollowTimeout
	}
	followCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(self.ctx, cancel)()
	return self.states.follow(followCtx, self.networkId, version, self.clock, timeout)
}

// What the log's answer for version is: nil once the store's gate judges by it, else errStorageGateBehind. A gate that
// holds no state lets nobody in, so the entry is confirmed all the same, and the first state the gate gives is taken from
// version on. It runs at the log's writer, and the gate reads the log's objects, never the sequencer.
func (self *StorageService) awaitGate(ctx context.Context, version uint64) error {
	waited := self.gateBehind == version
	self.gateBehind = 0
	if self.states.holds(self.networkId, version) || !waited && self.followGate(ctx, version) {
		return nil
	}
	if _, status := self.states.State(self.networkId); status != AclGateLoaded {
		// one writer at a time (ConfigSequencer), so nothing raises it between
		self.states.floor.Store(max(version, self.states.floor.Load()))
		return nil
	}
	return errStorageGateBehind
}

// The log core: the store's sequencer and its routes.
func (self *StorageService) ConfigSequencer() *ConfigSequencer {
	return self.sequencer
}

// Takes the store's log over from the holder that sequences it (ConfigSequencer.TakeOverLog), then gives the hint router
// and the log's ticks what an opening store's log gives them.
func (self *StorageService) TakeOverLog(ctx context.Context, args *ConfigLogTakeOverArgs) (*ConfigState, error) {
	state, err := self.sequencer.TakeOverLog(ctx, self.networkId, args)
	if err != nil {
		return nil, err
	}
	self.states.Changed(self.networkId)
	self.hints.HintTeam(state.Pin().GetVersion(), uint32(protocol.MessageType_AUTHORITY_HEAD_CHANGED))
	self.logTicks.Start()
	return state, nil
}

// The holder's cap, 0 for none (storage.cap; §11.13.1's cap row), refusing pushes that add payload once the store
// reaches it. Negative is refused.
func (self *StorageService) SetCap(capByteCount int64) error {
	if capByteCount < 0 {
		return errors.New("storage service: a negative cap")
	}
	self.cap.SetCap(capByteCount)
	return nil
}

// Turns storage format 2 and its deletions on or off in the open store (storage.format2; storage_format2.go), for every
// request and job from now on, and queues the purge's turn-on pass where this turned the purge on. A pass that was not
// queued is owed while the purge is on, so the same act again queues it.
func (self *StorageService) SetFormat2(ctx context.Context, format2 StorageFormat2) error {
	turnedOn := self.gates.SetFormat2(format2)
	owed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.purgeTurnOnOwed = format2.normalized().Purge && (self.purgeTurnOnOwed || turnedOn)
		return self.purgeTurnOnOwed
	}()
	engine, ok := self.evs.(StorageFormat2Engine)
	if !owed || !ok {
		return nil
	}
	if err := engine.PurgeTurnedOn(ctx); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.purgeTurnOnOwed = false
	return nil
}

// Storage format 2 as the store takes it now.
func (self *StorageService) Format2() StorageFormat2 {
	gate := self.gates.Format2()
	return StorageFormat2{
		On:    gate.Admits(connect.Id(self.networkId)),
		Purge: gate.Purge() == Format2On,
		Drop:  gate.Drop() == Format2On,
	}.normalized()
}

// Starts and pauses the jobs of an app host's store as its app opens and closes; a daemon's store ignores nothing,
// so a daemon host does not call it.
func (self *StorageService) SetAppOpen(open bool) {
	self.tasks.SetInUse(open)
}

// Takes a route of the Sidecar's own, its pairing route or remote mail, never the keyless service's: pattern is an
// exact path, or a prefix ending in /, that no route already names. A request reaches it only from a peer access
// allows.
func (self *StorageService) Mount(pattern string, access StorageRouteAccess, handler http.Handler) error {
	if !strings.HasPrefix(pattern, "/") || handler == nil || access < StorageRouteScoped || StorageRouteDriver < access {
		return errors.New("storage service: a route needs a path, an access and a handler")
	}
	self.routesLock.Lock()
	defer self.routesLock.Unlock()
	if slices.ContainsFunc(self.routes, func(route *storageRoute) bool { return route.pattern == pattern }) {
		return fmt.Errorf("storage service: %s is mounted already", pattern)
	}
	self.routes = append(self.routes, &storageRoute{pattern: pattern, access: access, handler: handler})
	return nil
}

// The route naming path: an exact one, else the longest prefix; nil for none.
func (self *StorageService) route(path string) *storageRoute {
	self.routesLock.RLock()
	defer self.routesLock.RUnlock()
	var found *storageRoute
	for _, route := range self.routes {
		if route.pattern == path {
			return route
		}
		if strings.HasSuffix(route.pattern, "/") && strings.HasPrefix(path, route.pattern) &&
			(found == nil || len(found.pattern) < len(route.pattern)) {
			found = route
		}
	}
	return found
}

// No stream, even an in-process one, extends a guest's store permission.
func (self *StorageService) indexerCurrent() bool {
	return self.volume == nil || self.volume.indexerHolds(self.networkId)
}

// The peer as the store judges it: the holder's own sidecar, in process, as admitted; any other by the classifier.
func (self *StorageService) classify(peer *StoragePeer) (*StoragePeer, error) {
	if !self.indexerCurrent() {
		return nil, ErrStoragePeerRefused
	}
	if !self.alone.serves(peer) {
		return nil, fmt.Errorf("%w: a restored store serves its holder alone", ErrStoragePeerRefused)
	}
	if peer == nil || peer.NetworkId != self.networkId {
		return nil, fmt.Errorf("%w: another network's client", ErrStoragePeerRefused)
	}
	if peer.InProcess {
		classified := peer.clone()
		classified.Class = StoragePeerAdmitted
		return classified, nil
	}
	return self.classifier.Classify(peer)
}

// Every request a stream carries. See the file header's routes row.
func (self *StorageService) ServeHTTP(w http.ResponseWriter, request *http.Request) {
	request.Header.Del("Authorization")
	request.Header.Del("Cookie")
	peer, ok := StoragePeerOf(request.Context())
	if !ok {
		http.Error(w, "no storage peer", http.StatusForbidden)
		return
	}
	route := self.route(request.URL.Path)
	if route == nil {
		http.NotFound(w, request)
		return
	}
	if peer.moved && route.pattern != StorageStoreMigrateRoute {
		http.Error(w, "the store moved", http.StatusForbidden)
		return
	}
	classified, err := self.classify(peer)
	switch {
	case errors.Is(err, ErrStoragePeerRefused):
		http.Error(w, "storage peer refused", http.StatusForbidden)
		return
	case err != nil:
		http.Error(w, "the store's state is not loaded", http.StatusServiceUnavailable)
		return
	}
	if !peer.InProcess && !route.access.allows(classified.Class) {
		http.Error(w, "storage peer refused", http.StatusForbidden)
		return
	}
	if !self.hostedLogServes(peer) {
		http.Error(w, errStorageHostedLogStale.Error(), http.StatusServiceUnavailable)
		return
	}
	if route.engine != nil && !route.engine.Ready() {
		http.Error(w, "the engine is not ready", http.StatusServiceUnavailable)
		return
	}
	if self.answerMovedRepo(w, peer, request) {
		return
	}
	leave, ok := self.admitWrite(peer, request)
	if !ok {
		http.Error(w, "the store takes no writes while its storage moves", http.StatusServiceUnavailable)
		return
	}
	defer leave()
	request, answered := self.admitNewRepo(w, request)
	if request == nil {
		return
	}
	defer answered()
	if !peer.InProcess {
		request = request.WithContext(WithStoragePeer(request.Context(), classified))
		if classified.Class == StoragePeerAdmitted {
			// how the network's devices learn whether to write format 2 here (storage_format2.go)
			w.Header().Set(StorageFormat2Header, self.Format2().headerValue())
		}
	}
	route.handler.ServeHTTP(w, request)
}

// Marks migrationId running into the store (storage_gates.go's Reseed) and lists it in the store's status until end.
func (self *StorageService) BeginInbound(migrationId Id) (end func()) {
	endGates := self.gates.BeginInbound(migrationId)
	self.stateLock.Lock()
	migration, ok := self.migrations[migrationId]
	if !ok {
		migration = &storageServiceMigration{state: protocol.StorageMigrationState_STORAGE_MIGRATION_RUNNING}
		self.migrations[migrationId] = migration
	}
	migration.count += 1
	self.stateLock.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			self.stateLock.Lock()
			migration.count -= 1
			if migration.count <= 0 {
				delete(self.migrations, migrationId)
			}
			self.stateLock.Unlock()
			endGates()
		})
	}
}

// Records what a running migration moves, for the store's status.
func (self *StorageService) SetMigrationProgress(migrationId Id, byteCount int64, movedByteCount int64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if migration, ok := self.migrations[migrationId]; ok {
		migration.byteCount = max(0, byteCount)
		migration.movedByteCount = max(0, movedByteCount)
	}
}

// One migration the store's status lists.
type storageServiceMigration struct {
	count          int
	state          protocol.StorageMigrationState
	byteCount      int64
	movedByteCount int64
}

// Ends the service: see the file header's close row. Safe more than once; each call answers the first's error.
func (self *StorageService) Close() error {
	self.closeOnce.Do(func() {
		testHookBarrier("storage_service.close.before", self.directory)
		self.stateLock.Lock()
		self.closed = true
		self.stateLock.Unlock()
		self.closeErr = self.closeParts()
		// after the parts, whose last pushes may still hint
		self.wake.Close()
		testHookBarrier("storage_service.close.after", self.directory)
	})
	return self.closeErr
}

// Closes whatever has opened, in reverse.
func (self *StorageService) closeParts() error {
	var errs []error
	if self.server != nil {
		self.listener.Close()
		// requests in flight end, a push's head CAS committing or failing; idle streams close
		errs = append(errs, self.server.Shutdown(context.Background()))
		<-self.served
	}
	// the hints streams end with the service's context
	self.cancel()
	self.streams.Wait()
	if self.evs != nil {
		self.gkm.Drain()
		self.evs.Drain()
	}
	closeStorageEngines(self.evs, self.gkm)
	if self.tasks != nil {
		self.tasks.CloseAndWait()
	}
	if self.memory != nil {
		self.memory.Close()
	}
	if self.clockCheck != nil {
		self.clockCheck.Close()
	}
	if self.backend != nil {
		errs = append(errs, self.backend.Close())
	}
	return errors.Join(errs...)
}

// Limits for a store whose device has heard nothing from api.
type storageServiceNoLimits struct{}

// No limits, and false: api has answered nothing.
func (storageServiceNoLimits) StorageLimits() (*QuotaLimits, bool) {
	return nil, false
}

// An export's one consistent snapshot of the store (D-EVS-79; storage_export.go): the backend's hold
// (StorageBackend.HoldExport), under which GC, purge, drop and shred deletions keep what they remove aside for the
// snapshot, with its frozen listing, and the log's tip and Genesis read from what the hold froze. ErrStorageExportHeld
// while another export holds the store. The caller releases it.
func (self *StorageService) ExportSnapshot(ctx context.Context) (*StorageExportSnapshot, error) {
	if !self.indexerCurrent() {
		return nil, ErrStorageStoreUnreachable
	}
	hold, err := self.backend.HoldExport(ctx)
	if err != nil {
		return nil, err
	}
	snapshot, err := NewStorageExportSnapshot(ctx, self.networkId, hold, self.ExportSettings())
	if err != nil {
		hold.Release()
		return nil, err
	}
	return snapshot, nil
}

// The limits this store's exports run on: the tuning's, each value out of range its default.
func (self *StorageService) ExportSettings() *StorageExportSettings {
	return storageExportSettingsOrDefault(self.tuning.Export)
}
