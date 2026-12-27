//go:build !sidecar_http && !ios_extension

// §8.9's gate cache: one per process, which every gate service shares (C-09), holding each network's verified state
// at its newest position so a check reads it with no lock and no I/O (D-ACL-16, R-ACL-8, I-12).
//
// Per network the cache keeps a rows-only ConfigLog (TEAM-M2-11) and an atomic.Pointer to its snapshot (n, A_n, the
// ConfigState and its AclState), so a state's bitsets are built once per position, never per check. State is one map
// read: a network the cache holds nothing of costs one miss and no I/O, which a gate whose networks all have logs (evs,
// gkm) answers as not loaded after asking for a load, and a network the cache tracks with nothing loaded reports not
// loaded, which every gate refuses or answers unavailable, never allows.
//
// Loads run on goroutines of their own, outside every packet lock: on Changed, which api's INCR of {acl_<networkId>}v
// reaches through ServiceHost.Redis's shared subscriber (Watch) or server's keyEventSubscriber, on a resubscription,
// and on a poll every PollInterval plus jitter, so a revocation whose event was lost still lands. Triggers coalesce:
// one load per network at a time, and a trigger during it causes exactly one more. LoadConcurrency bounds loads across
// networks (§8.18's fan-out risk).
//
// One entry can reach Changed more than once: api's script INCRs {acl_}v and then EXPIREs it, two keyspace events
// under notify-keyspace-events Kg$sx. A second trigger that lands after the load took its due owes that one more load,
// which reads the log as it then stands, an entry appended since included. It installs, and so tells the install
// callbacks, only a state newer than the one held, after that state is installed, and at most once.
//
// A load checks every entry's chain from this process's own pin, wherever the source read it (ConfigLog.ApplyRun): a
// run that breaks a link, a lower n, or a second A_n at a position the cache holds is refused with an alarm, and the
// old state keeps serving; a cold start is held to the pin the cache last held for the network. The cache writes
// nothing anywhere, {acl_}e included.
//
// Memory is bounded by ByteBudget over each network's retained entries and rows: past it, the networks read longest
// ago lose their loaded state and keep their pins, up to UnloadedCount of them.
//
// What follows the cache rather than asking it (acl_gate_networks.go; QD-718): Networks lists the networks it holds
// a loaded state of, SidecarNetwork answers which of them holds a sidecar's row, and AddInstallCallback's callbacks
// run after each new snapshot is installed, so a follower woken by one reads the new state and never the one before.
//
// A network whose log lives in a local store, Community's (D-ACL-26, owner decision 816), has no log at api: its source
// answers ErrAclGateLocalStore, which it gives only on api's definitive marker and the tier fact both (acl_gate_source.go,
// acl_gate_api_source.go), and State then reports AclGateLocalStore with no snapshot, which a gate answers on membership
// alone. The cache keeps no log or rows of it and asks for no load on a check: the poll asks again, so an upgrade's
// adoption, which gives the network a log at api, replaces the status with a loaded state within PollInterval or at
// the {acl_}v event of its first entry. A loaded network the source then calls local (a downgrade's grace ending, or a
// gate outside evs and gkm in one, question storage-plan-gates-in-grace) drops its state and keeps its pin, so a later
// adoption loads no lower. evs's and gkm's sources never answer local: they judge api's last state alone (§8.9).
//
// Close stops the poll and the loads and starts no load after; CloseAndWait also waits for every goroutine the cache
// started, the poll and each network's loader, so nothing the cache calls (OnLoad, an install callback, the source)
// runs once it returns. An owner that tears down what those touch, a test's world among them, waits there first.
//
// Safe for concurrent use. The install of a new snapshot is this cache's linearization point, between the
// acl_gate.install barriers. Nothing here creates, derives or unwraps a key, so nothing calls testHookSecret.

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What State says of a network.
type AclGateStatus int

const (
	// The cache holds nothing of the network: no log it was told of, or one it has forgotten. A gate whose networks
	// all have logs asks for a load and refuses meanwhile.
	AclGateUnknown AclGateStatus = iota
	// The network has a log the cache tracks and no verified state is loaded: refuse, or answer unavailable.
	AclGateNotLoaded
	// A verified state is loaded.
	AclGateLoaded
	// The network keeps its log in a local store, Community's (D-ACL-26): api holds no log of it, so a gate checks only
	// that both ends are its clients, every check that is no policy still standing. Re-polled, and replaced by a loaded
	// state once an adoption gives the network a log at api.
	AclGateLocalStore
)

// What an AclGateSource answers for a network whose log lives in a local store, Community's (D-ACL-26): api's
// definitive local_store marker, confirmed by the tier fact. Never a failure of the load: AclGateCache reports the
// network AclGateLocalStore.
var ErrAclGateLocalStore = errors.New("acl gate: the network's log is in a local store")

// One network's verified state at one position, immutable.
type AclGateSnapshot struct {
	// (n, A_n).
	Pin *bridge.AuthPin
	// The rows-only state S(n), which the cache's log built.
	Config *ConfigState
	// Its acl part.
	Acl *AclState
}

// Whether the state is older than the one principal's token was scoped from, its proj_v: what it then refuses, the
// newer one may hold, so a gate answers that it cannot tell yet, and asks for the load (§7.9's read row).
func (self *AclGateSnapshot) Behind(principal *Principal) bool {
	return self.Pin.GetVersion() < principal.ProjVersion
}

// What the cache has done since it started, for the host's metrics.
type AclGateStats struct {
	// Loads that ran, cold starts included.
	LoadCount uint64
	// Loads that failed to read, the old state kept.
	LoadFailureCount uint64
	// Runs refused for a broken link, a lower n or a second A_n at a held position, and forks: each an alarm.
	AlarmCount uint64
	// Networks whose loaded state the byte budget evicted.
	EvictionCount uint64
}

// One network the cache tracks.
type aclGateNetwork struct {
	networkId Id
	snapshot  atomic.Pointer[AclGateSnapshot]
	// the cache's epoch when a gate last read it, for the least-recently-read eviction
	lastRead atomic.Uint64
	// the source's last load answered ErrAclGateLocalStore and no state is installed since (AclGateLocalStore)
	local atomic.Bool

	stateLock sync.Mutex
	// a load is running, and the network's loader owns log and byteCount until it stops
	loading bool
	// a trigger came while loading, or before the loader took it
	dirty bool
	// the rows-only log, nil before a cold start and after an eviction
	log *ConfigLog
	// the signing keys the log's rows name by hash, where the settings give no store; nil where log is
	signingKeys *SigningKeyStore
	// the pin the network last held, which a cold start may not land below
	floor *bridge.AuthPin
	// what the log keeps, ConfigLog.RetainedByteCount, and signingKeys
	byteCount int64
}

// §8.9's per-process gate cache.
type AclGateCache struct {
	ctx      context.Context
	cancel   context.CancelFunc
	source   AclGateSource
	clock    Clock
	settings *AclGateSettings
	log      Logger

	// read with no lock; replaced whole under stateLock
	networks  atomic.Pointer[map[Id]*aclGateNetwork]
	stateLock sync.Mutex
	// bumped every poll, a coarse clock for the least-recently-read order that a check can stamp cheaply
	epoch atomic.Uint64
	// bounds loads across networks
	loadSlots chan struct{}

	// whether Close ran, and the goroutines the cache started, the poll and each loader: one is counted only under
	// lifecycleLock while the cache is open, so CloseAndWait's wait never meets one counted after it began
	lifecycleLock sync.Mutex
	closed        bool
	goroutines    sync.WaitGroup

	// which loaded networks hold a row of each sidecar (acl_gate_networks.go)
	sidecars *aclGateSidecarIndex
	// what runs after each install: read with no lock, replaced whole under stateLock
	installCallbacks atomic.Pointer[[]*aclGateInstallCallback]

	// every network's byteCount, and how many tracked networks hold no log
	byteTotal     atomic.Int64
	unloadedCount atomic.Int64

	loadCount        atomic.Uint64
	loadFailureCount atomic.Uint64
	alarmCount       atomic.Uint64
	evictionCount    atomic.Uint64
}

// A cache reading source, its poll running on clock until ctx ends or Close. A nil source loads nothing, so every
// network it is told of stays not loaded; a nil clock is real time.
func NewAclGateCache(ctx context.Context, source AclGateSource, clock Clock, settings *AclGateSettings) *AclGateCache {
	if settings == nil {
		settings = DefaultAclGateSettings()
	}
	if clock == nil {
		clock = RealClock{}
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	self := &AclGateCache{
		ctx:       cancelCtx,
		cancel:    cancel,
		source:    source,
		clock:     clock,
		settings:  settings,
		log:       loggerOrDefault(settings.Log),
		loadSlots: make(chan struct{}, max(1, settings.LoadConcurrency)),
		sidecars:  newAclGateSidecarIndex(),
	}
	networks := map[Id]*aclGateNetwork{}
	self.networks.Store(&networks)
	installCallbacks := []*aclGateInstallCallback{}
	self.installCallbacks.Store(&installCallbacks)
	self.epoch.Store(1)
	self.goroutines.Add(1)
	go func() {
		defer self.goroutines.Done()
		self.run()
	}()
	return self
}

// Stops the poll and every load at its next step, and starts no load after. Snapshots already installed stay
// readable. Returns at once, with a load perhaps still finishing; CloseAndWait waits for it.
func (self *AclGateCache) Close() {
	func() {
		self.lifecycleLock.Lock()
		defer self.lifecycleLock.Unlock()
		self.closed = true
	}()
	self.cancel()
}

// Close, then waits until the poll and every loader have returned, so no OnLoad or install callback runs after it.
// What the cache calls (OnLoad, an install callback, the source) must not call it: the goroutine it runs on is one the
// wait is for.
func (self *AclGateCache) CloseAndWait() {
	self.Close()
	self.goroutines.Wait()
}

// The network's verified state and what the cache says of it: one map read, no lock, no I/O and no allocation.
// Snapshot is nil unless the status is AclGateLoaded.
func (self *AclGateCache) State(networkId Id) (*AclGateSnapshot, AclGateStatus) {
	network := (*self.networks.Load())[networkId]
	if network == nil {
		return nil, AclGateUnknown
	}
	network.lastRead.Store(self.epoch.Load())
	snapshot := network.snapshot.Load()
	if snapshot == nil {
		if network.local.Load() {
			return nil, AclGateLocalStore
		}
		return nil, AclGateNotLoaded
	}
	return snapshot, AclGateLoaded
}

// Returns the verified snapshot or queues a load and returns nil. Requests
// requeue evicted networks and failed first loads because the periodic poll refreshes loaded networks only. A network
// the cache holds as a local store queues nothing: the poll asks for it again, so a request on it costs no load.
func RequestAclGateSnapshot(source AclContractStateSource, networkId Id) *AclGateSnapshot {
	if source == nil {
		return nil
	}
	snapshot, status := source.State(networkId)
	if status == AclGateLoaded && snapshot != nil {
		return snapshot
	}
	if status != AclGateLocalStore {
		source.Changed(networkId)
	}
	return nil
}

// Tells the cache the network's log moved, or that a gate needs it: tracks the network, and starts a load, or marks
// one due after the load running. Never blocks or reads, so the shared subscriber's callback may call it.
func (self *AclGateCache) Changed(networkId Id) {
	self.trigger(self.track(networkId))
}

// Loads every network that holds a log again, and every network held as a local store, as a resubscription asks:
// whatever was published in the gap is gone, an adoption's first entry included.
func (self *AclGateCache) Resync() {
	for _, network := range *self.networks.Load() {
		if network.snapshot.Load() != nil || network.local.Load() {
			self.trigger(network)
		}
	}
}

// Watches every network's {acl_}v on the process's shared key-event subscriber, which calls Changed for each INCR and
// Resync for a resubscription. Returns what stops it.
func (self *AclGateCache) Watch(redis Redis) (remove func(), err error) {
	return redis.AddKeyEventCallback(AclVersionKeyPattern, func(event RedisKeyEvent) {
		if event.Resync {
			self.Resync()
			return
		}
		if networkId, ok := ParseAclVersionKey(event.Key); ok {
			self.Changed(networkId)
		}
	})
}

// What the cache has counted.
func (self *AclGateCache) Stats() AclGateStats {
	return AclGateStats{
		LoadCount:        self.loadCount.Load(),
		LoadFailureCount: self.loadFailureCount.Load(),
		AlarmCount:       self.alarmCount.Load(),
		EvictionCount:    self.evictionCount.Load(),
	}
}

// The network's entry, made when the cache holds none.
func (self *AclGateCache) track(networkId Id) *aclGateNetwork {
	if network := (*self.networks.Load())[networkId]; network != nil {
		return network
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	networks := *self.networks.Load()
	if network := networks[networkId]; network != nil {
		return network
	}
	network := &aclGateNetwork{networkId: networkId}
	network.lastRead.Store(self.epoch.Load())
	next := configCloneMap(networks)
	next[networkId] = network
	self.networks.Store(&next)
	self.unloadedCount.Add(1)
	return network
}

// Marks a load due and starts the network's loader when none runs. A closed cache starts none.
func (self *AclGateCache) trigger(network *aclGateNetwork) {
	start := func() bool {
		network.stateLock.Lock()
		defer network.stateLock.Unlock()
		network.dirty = true
		if network.loading {
			return false
		}
		network.loading = true
		return true
	}()
	if !start {
		return
	}
	if !self.addGoroutine() {
		// closed: no loader runs to clear the mark
		func() {
			network.stateLock.Lock()
			defer network.stateLock.Unlock()
			network.loading = false
		}()
		return
	}
	go func() {
		defer self.goroutines.Done()
		self.loader(network)
	}()
}

// Counts one more goroutine for CloseAndWait to wait for, or false once the cache is closed.
func (self *AclGateCache) addGoroutine() bool {
	self.lifecycleLock.Lock()
	defer self.lifecycleLock.Unlock()
	if self.closed {
		return false
	}
	self.goroutines.Add(1)
	return true
}

// Loads the network while triggers keep coming, one load at a time, each holding one of the process's load slots, and
// waits FailureBackoff after a load that failed, and after one that found a local store: a gate that asks at each check of
// such a network, for the log an adoption brings, costs one read a wait as well.
func (self *AclGateCache) loader(network *aclGateNetwork) {
	for {
		due := func() bool {
			network.stateLock.Lock()
			defer network.stateLock.Unlock()
			if !network.dirty || self.ctx.Err() != nil {
				network.loading = false
				return false
			}
			network.dirty = false
			return true
		}()
		if !due {
			return
		}
		select {
		case self.loadSlots <- struct{}{}:
		case <-self.ctx.Done():
			func() {
				network.stateLock.Lock()
				defer network.stateLock.Unlock()
				network.loading = false
			}()
			return
		}
		err := self.load(network)
		<-self.loadSlots
		self.evict(network)
		if onLoad := self.settings.OnLoad; onLoad != nil {
			var pin *bridge.AuthPin
			if snapshot := network.snapshot.Load(); snapshot != nil {
				pin = snapshot.Pin
			}
			onLoad(network.networkId, pin, err)
		}
		if (err != nil || network.local.Load()) && 0 < self.settings.FailureBackoff {
			// triggers meanwhile coalesce into the one load after the wait
			select {
			case <-self.clock.After(self.settings.FailureBackoff):
			case <-self.ctx.Done():
				func() {
					network.stateLock.Lock()
					defer network.stateLock.Unlock()
					network.loading = false
				}()
				return
			}
		}
	}
}

// One load: a cold start from the source's retained run, held to the network's floor, or the run after the log's
// pin; then the new snapshot's install. Any failure keeps the old snapshot, and comes back.
func (self *AclGateCache) load(network *aclGateNetwork) error {
	if self.source == nil {
		return errAclGateNoSource
	}
	self.loadCount.Add(1)
	ctx := self.ctx
	if 0 < self.settings.LoadTimeout {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(self.ctx, self.settings.LoadTimeout)
		defer cancel()
	}
	networkId := network.networkId
	var loadErr error
	rowsSource := ConfigRowsOnlySource(func(rowsNetworkId Id, rowsSha256 []byte) ([]byte, error) {
		return self.source.Rows(ctx, rowsNetworkId, rowsSha256)
	})
	logSettings := self.settings.ConfigLog
	if logSettings == nil {
		logSettings = DefaultConfigLogSettings()
		logSettings.Log = self.settings.Log
	}
	// Rows name a key by its hash alone, and a log that starts at a base applies none of the entries before it, so the keys
	// those entries carry are kept here: every device's signature is checked under its own key, as api checks it.
	signingKeys := (*SigningKeyStore)(nil)
	if logSettings.SigningKeys == nil {
		if signingKeys = network.signingKeys; signingKeys == nil {
			signingKeys = newConfigSigningKeyStore(nil)
		}
		copied := *logSettings
		copied.SigningKeys = signingKeys
		logSettings = &copied
	}

	log := network.log
	if log == nil {
		genesis, err := self.source.Genesis(ctx, networkId)
		if errors.Is(err, ErrAclGateLocalStore) {
			self.markLocal(network)
			return nil
		}
		if err != nil {
			return self.loadFailed(networkId, "genesis", err)
		}
		entries, err := self.source.Entries(ctx, networkId, nil)
		if errors.Is(err, ErrAclGateLocalStore) {
			self.markLocal(network)
			return nil
		}
		if err != nil {
			return self.loadFailed(networkId, "entries", err)
		}
		floor := func() *bridge.AuthPin {
			network.stateLock.Lock()
			defer network.stateLock.Unlock()
			return network.floor
		}()
		aclGateKeepSigningKeys(signingKeys, entries)
		log, err = restoreConfigLogRowsOnly(logSettings, &ConfigRetained{SignedGenesis: genesis, Entries: entries}, rowsSource, floor, &networkId)
		if err != nil {
			if !aclGateReadEnded(err) && (errors.Is(err, ErrConfigRunRefused) || errors.Is(err, ErrConfigBelowPin) || errors.Is(err, ErrConfigFork)) {
				return self.alarm(networkId, err)
			}
			return self.loadFailed(networkId, "cold start", err)
		}
		aclGateForgetSigningKeys(signingKeys, log.State())
		func() {
			network.stateLock.Lock()
			defer network.stateLock.Unlock()
			network.log, network.signingKeys = log, signingKeys
		}()
		self.unloadedCount.Add(-1)
	} else {
		entries, err := self.source.Entries(ctx, networkId, log.Pin())
		if errors.Is(err, ErrAclGateLocalStore) {
			self.markLocal(network)
			return nil
		}
		if err != nil {
			return self.loadFailed(networkId, "entries", err)
		}
		_, err = log.ApplyRun(entries, rowsSource)
		if errors.Is(err, ErrConfigEntryAhead) {
			// Retention advanced past our pin. Keep the original genesis and the
			// verified pin until a signed base and its entire tail verify.
			retained := &ConfigRetained{SignedGenesis: log.signedGenesis, Entries: entries}
			aclGateKeepSigningKeys(signingKeys, entries)
			var restored *ConfigLog
			restored, err = restoreConfigLogRowsOnly(logSettings, retained, rowsSource, log.Pin(), &networkId)
			if err == nil {
				log = restored
				network.stateLock.Lock()
				network.log = restored
				network.stateLock.Unlock()
			}
		}
		if err != nil {
			if !aclGateReadEnded(err) && (errors.Is(err, ErrConfigRunRefused) || errors.Is(err, ErrConfigFork)) {
				loadErr = self.alarm(networkId, err)
			} else {
				loadErr = self.loadFailed(networkId, "run", err)
			}
			// entries before a failure that is no refusal applied: their state still installs below
		}
	}
	byteCount := log.RetainedByteCount()
	if signingKeys != nil {
		byteCount += int64(len(signingKeys.held())) * bridge.SigningPublicKeySize
	}
	func() {
		network.stateLock.Lock()
		defer network.stateLock.Unlock()
		self.byteTotal.Add(byteCount - network.byteCount)
		network.byteCount = byteCount
	}()
	if err := self.install(network, log.State()); err != nil {
		return err
	}
	return loadErr
}

// Keeps in store each signing key that entries, a source's run, carry: an admission's, a Delegation's, and those of one that
// is proposed. Nothing is checked, and nothing need be: a key is found by its own hash alone, which the rows name. Nil for
// store, where the settings gave one, keeps none.
func aclGateKeepSigningKeys(store *SigningKeyStore, entries [][]byte) {
	if store == nil {
		return
	}
	keep := func(body proto.Message) {
		// a key of another size is none, and its hash is in no row
		switch body := body.(type) {
		case *protocol.SidecarAdmit:
			_, _ = store.Keep(body.GetIdentityPublicKey())
		case *protocol.Delegation:
			_, _ = store.Keep(body.GetPubkey())
		}
	}
	for _, entryBytes := range entries {
		entry := &bridge.AuthEntry{}
		if proto.Unmarshal(entryBytes, entry) != nil || entry.GetKind() != bridge.AuthEntryKindStatement {
			continue
		}
		statement, err := configParseStatementUnverified(entry)
		if err != nil {
			continue
		}
		keep(statement.body)
		proposal, ok := statement.body.(*protocol.AuthorityProposal)
		if !ok {
			continue
		}
		switch bridge.SignedType(proposal.GetStatementType()) {
		case bridge.SignedType_SIGNED_SIDECAR_ADMIT, bridge.SignedType_SIGNED_DELEGATION:
			if proposed, err := configProposedStatement(proposal, nil, 0, 0); err == nil {
				keep(proposed.body)
			}
		}
	}
}

// Lets go of each key that no row of state names, once a cold start is past the entries that carried them all.
func aclGateForgetSigningKeys(store *SigningKeyStore, state *ConfigState) {
	if store == nil {
		return
	}
	named := map[[bridge.SigningKeyHashSize]byte]bool{}
	name := func(keyHash []byte) {
		if len(keyHash) == bridge.SigningKeyHashSize {
			named[[bridge.SigningKeyHashSize]byte(keyHash)] = true
		}
	}
	for _, row := range state.sidecars {
		name(row.GetIdentityKeySha256())
	}
	for _, row := range state.delegations {
		name(row.GetPubkeySha256())
	}
	store.retain(named)
}

// Installs a state's snapshot, never one at or below what the network holds, then the network's sidecars in the
// index, and last tells the install callbacks, which so read the new snapshot and the new index.
func (self *AclGateCache) install(network *aclGateNetwork, state *ConfigState) error {
	acl, err := state.Acl()
	if err != nil {
		return self.alarm(network.networkId, err)
	}
	pin := state.Pin()
	if current := network.snapshot.Load(); current != nil && pin.GetVersion() <= current.Pin.GetVersion() {
		return nil
	}
	barrierKey := network.networkId.String()
	snapshot := &AclGateSnapshot{Pin: pin, Config: state, Acl: acl}
	testHookBarrier("acl_gate.install.before", barrierKey)
	network.snapshot.Store(snapshot)
	// an adoption's state replaces the local status; State reads the snapshot first, so no check sees neither
	network.local.Store(false)
	testHookBarrier("acl_gate.install", barrierKey)
	func() {
		network.stateLock.Lock()
		defer network.stateLock.Unlock()
		network.floor = pin
	}()
	self.sidecars.install(network.networkId, state.SidecarIds())
	testHookBarrier("acl_gate.install.after", barrierKey)
	for _, installCallback := range *self.installCallbacks.Load() {
		installCallback.callback(network.networkId, snapshot)
	}
	return nil
}

// Holds the network as a local store (AclGateLocalStore): its loaded state, log and rows dropped, its sidecars out of
// the index, and its pin kept as the floor a later adoption may not land below. Runs on the network's loader.
func (self *AclGateCache) markLocal(network *aclGateNetwork) {
	func() {
		network.stateLock.Lock()
		defer network.stateLock.Unlock()
		if snapshot := network.snapshot.Load(); snapshot != nil {
			network.floor = snapshot.Pin
		}
		if network.log != nil {
			self.byteTotal.Add(-network.byteCount)
			network.log, network.signingKeys = nil, nil
			network.byteCount = 0
			self.unloadedCount.Add(1)
		}
		network.snapshot.Store(nil)
	}()
	self.sidecars.remove(network.networkId)
	if !network.local.Swap(true) {
		self.log.Infof("[acl_gate]%s keeps its log in a local store: gates check membership alone", network.networkId)
	}
}

// A load that read nothing usable, the old state kept: err, logged and counted.
func (self *AclGateCache) loadFailed(networkId Id, step string, err error) error {
	self.loadFailureCount.Add(1)
	self.log.Warningf("[acl_gate]%s load failed at its %s: %v", networkId, step, err)
	return err
}

// Whether err is a read that the gate's close or LoadTimeout ended. The replay names any rows it could not read a fork,
// and one that ended early says nothing of the log.
func aclGateReadEnded(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// A run the chain check refused, a lower n or a fork, while the old state keeps serving: err, alarmed.
func (self *AclGateCache) alarm(networkId Id, err error) error {
	self.alarmCount.Add(1)
	self.log.Errorf("[acl_gate]%s alarm, the old state keeps serving: %v", networkId, err)
	return err
}

// A cache with no source loads nothing.
var errAclGateNoSource = errors.New("no gate source")

// Past ByteBudget, drops the loaded state of the networks read longest ago, never a loading one or the one just
// loaded, keeping each one's pin and taking its sidecars out of the index; past UnloadedCount, forgets the longest
// unread unloaded networks. A load within both bounds costs two atomic reads here.
func (self *AclGateCache) evict(loaded *aclGateNetwork) {
	overBytes := 0 < self.settings.ByteBudget && self.settings.ByteBudget < self.byteTotal.Load()
	overUnloaded := int64(max(0, self.settings.UnloadedCount)) < self.unloadedCount.Load()
	if !overBytes && !overUnloaded {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	networks := *self.networks.Load()
	byLastRead := make([]*aclGateNetwork, 0, len(networks))
	for _, network := range networks {
		byLastRead = append(byLastRead, network)
	}
	slices.SortFunc(byLastRead, func(a *aclGateNetwork, b *aclGateNetwork) int {
		return cmp.Compare(a.lastRead.Load(), b.lastRead.Load())
	})
	for _, network := range byLastRead {
		if self.byteTotal.Load() <= self.settings.ByteBudget || self.settings.ByteBudget <= 0 {
			break
		}
		if network == loaded {
			continue
		}
		func() {
			network.stateLock.Lock()
			defer network.stateLock.Unlock()
			if network.loading || network.log == nil {
				return
			}
			if snapshot := network.snapshot.Load(); snapshot != nil {
				network.floor = snapshot.Pin
			}
			self.byteTotal.Add(-network.byteCount)
			network.log, network.signingKeys = nil, nil
			network.byteCount = 0
			network.snapshot.Store(nil)
			self.sidecars.remove(network.networkId)
			self.unloadedCount.Add(1)
			self.evictionCount.Add(1)
		}()
	}
	if self.unloadedCount.Load() <= int64(max(0, self.settings.UnloadedCount)) {
		return
	}
	next := configCloneMap(networks)
	for _, network := range byLastRead {
		if self.unloadedCount.Load() <= int64(max(0, self.settings.UnloadedCount)) {
			break
		}
		forget := func() bool {
			network.stateLock.Lock()
			defer network.stateLock.Unlock()
			return !network.loading && network.log == nil && network != loaded
		}()
		if forget {
			delete(next, network.networkId)
			self.unloadedCount.Add(-1)
		}
	}
	self.networks.Store(&next)
}

// The poll: every PollInterval plus up to PollJitter, every network holding a log loads again, and the epoch moves.
func (self *AclGateCache) run() {
	if self.settings.PollInterval <= 0 {
		return
	}
	for {
		wait := self.settings.PollInterval
		if 0 < self.settings.PollJitter {
			wait += time.Duration(rand.Int64N(int64(self.settings.PollJitter) + 1))
		}
		select {
		case <-self.ctx.Done():
			return
		case <-self.clock.After(wait):
		}
		self.epoch.Add(1)
		self.Resync()
	}
}
