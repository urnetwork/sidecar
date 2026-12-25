// The engine, §4.5's stream form: §13.5's layer-4 router by SNI, which holds no user key and presents
// no certificate (D-TLS-1, D-TLS-3). This file is the contract the tlsedge tasks share: the engine's
// state, its loops and its lifecycle. names.go maps a name, kill_set.go holds the kill switch and
// negative_cache.go absorbs scans, all in memory, so a connection's path reads no store (I-12).
//
// Three loops feed that memory off every connection's path. The names loop reads the label map, a
// snapshot at start and its changes every NameReloadInterval, a new snapshot when the root's restore
// serial moves (plan-TLS-edge-data-source), and beside it the active custom hosts whole (TLS-M6-02).
// The kills loop reads network_tls_suspension every KillReloadInterval with each named network's {tes_}
// hash, and in between the hash of each network a key event names (KillChanged). The visitor keys' loop
// reads the fleet's daily key each VisitorKeyRefreshInterval and at the date change
// (plan-TLS-visitor-hash-key). A failed read keeps the last answer, so a running process outlives a
// store outage on what it holds, while one started then stays not ready; a failed key read only leaves
// the process on its own key for the day.
//
// The connection path itself, §13.5's steps in order, is conn.go's and splice.go's, with lease.go's
// accounting and records.go's connection records; drain.go ends the engine. The charge loops in charge_revoke.go
// read api's chg- keys and revocation marks for the front's charge binds (charge_rpc.go, charge_payer.go;
// owner decisions 812 and 813).
//
// Every wait is on the host's clock, never a socket deadline or a sleep. Safe for concurrent use.

package tlsedgeservice

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/urnetwork/sidecar"
)

var _ sidecar.StreamEngine = (*TlsEdgeService)(nil)

// Serve was given a listener on a port tlsedge does not serve.
var ErrTlsEdgePort = errors.New("tlsedge serves only TCP 443, 8443, 8883 and 5671")

// The engine. Hosts call Serve once for each listener.
type TlsEdgeService struct {
	ctx      context.Context
	cancel   context.CancelFunc
	host     *sidecar.ServiceHost
	store    TlsEdgeStore
	dialer   TlsEdgeDialer
	settings *TlsEdgeSettings
	clock    sidecar.Clock
	metrics  *tlsEdgeMetrics

	names         *TlsEdgeNames
	kills         *TlsKillSet
	negativeCache *tlsNegativeCache
	visitorKeys   *TlsVisitorKeys
	caps          *TlsEdgeCaps
	limits        *tlsEndpointLimitsCache
	// Nil when the host gave no Quota, and then no connection is routed (lease.go).
	usage   *sidecar.QuotaUsageBatcher
	leases  *tlsEdgeLeases
	records *tlsConnectionRecords

	// Wakes the kills loop for a key event or a resync.
	killWake chan struct{}
	// Rises at each change to the kill set, so the connection path's walk, and a test, can see one land.
	killChangeCount *sidecar.MonitorValue[uint64]
	// Rise at each finished read of the label map and each finished kill reload, failed or not, so a
	// wait can see one land and then move a fake clock past the next.
	nameLoadCount *sidecar.MonitorValue[uint64]
	killLoadCount *sidecar.MonitorValue[uint64]
	// Rises at each finished read of the fleet's visitor key, failed or not.
	visitorKeyRefreshCount *sidecar.MonitorValue[uint64]
	// Whether a kill reload has read the rows and every key they and the last reads named.
	killsLoaded *sidecar.MonitorValue[bool]
	// Rises as each connection ends, after it is counted.
	connectionEndCount *sidecar.MonitorValue[uint64]
	// Rises as each connection is spliced, once the indexes hold it: what a test waits on before it names the
	// connection in a bind.
	spliceAddCount *sidecar.MonitorValue[uint64]

	// api's chg- keys as last loaded, nil until a load answers, and what loads them, nil for none
	// (charge_revoke.go)
	chargeKeys     atomic.Pointer[sidecar.TlsChargeGrantKeys]
	chargeKeysLoad func() (*sidecar.TlsChargeGrantKeys, error)
	// Wake the worker for a live key event or the maintenance worker for a resync.
	chargeEventWake chan struct{}
	chargeSweepWake chan struct{}
	// Rise at each finished key load and each finished pass of the respective worker.
	chargeKeyLoadCount   *sidecar.MonitorValue[uint64]
	chargeSweepPassCount *sidecar.MonitorValue[uint64]
	chargeEventPassCount *sidecar.MonitorValue[uint64]

	loopGroup       sync.WaitGroup
	connectionGroup sync.WaitGroup

	stateLock             sync.Mutex
	killPendingNetworkIds map[sidecar.Id]bool
	killResyncPending     bool
	draining              bool
	// a drain's wait is over: what is open resets, and what is still setting up ends itself
	drainReset      bool
	closed          bool
	liveListeners   map[net.Listener]bool
	liveConnections map[net.Conn]bool
	// connections past their setup, by listening network
	networkIdSplices map[sidecar.Id]map[*tlsEdgeConnection]bool
	// the same, by the network that pays for each now: the listening one, or a visitor's from a charge bind, so a
	// spent network's walk finds what it pays for (charge_payer.go)
	payerNetworkIdSplices map[sidecar.Id]map[*tlsEdgeConnection]bool
	// the same, by TlsEdgeOpen's connection id, which a charge bind names
	connectionIdSplices map[sidecar.Id]*tlsEdgeConnection
	// charge bindings pending or live, by grant, which a revocation ends
	grantIdBindings map[sidecar.Id]map[*tlsChargeBinding]bool
	// grants a {tcr_} event named whose marks the event worker reads next, and a resync of every bound grant's
	chargePendingGrantIds map[sidecar.Id]bool
	chargeResyncPending   bool
}

// What a host may give the engine beyond NewTlsEdgeService's arguments, each optional, so a host that gives none
// builds and serves as before. A nil field leaves its feature closed.
type TlsEdgeDeps struct {
	// api's chg- public keys, which charge binds verify grants under (§7.8, §13.7): the block's
	// oauth-jwks-chg.json through sidecar.ParseTlsChargeGrantKeys (tls-signin-plan-chg-keys-at-tlsedge). Read at
	// start and each ChargeKeysReloadInterval on the engine's goroutine, a failed read keeping the last keys. Nil:
	// every bind answers BAD_GRANT, and readiness is unchanged.
	ChargeKeys func() (*sidecar.TlsChargeGrantKeys, error)
}

// Starts the engine and its loops, which run until ctx ends or Close. host needs Redis, for the {tes_}
// keys, and Metrics. A nil store or dialer is allowed and leaves the engine not ready: with no store it
// loads nothing, and with no dialer nothing could be routed. It takes no TlsEdgeDeps, so every charge bind
// answers BAD_GRANT.
func NewTlsEdgeService(
	ctx context.Context,
	host *sidecar.ServiceHost,
	store TlsEdgeStore,
	dialer TlsEdgeDialer,
	settings *TlsEdgeSettings,
) (*TlsEdgeService, error) {
	return NewTlsEdgeServiceWithDeps(ctx, host, store, dialer, settings, nil)
}

// NewTlsEdgeService with deps, nil for none.
func NewTlsEdgeServiceWithDeps(
	ctx context.Context,
	host *sidecar.ServiceHost,
	store TlsEdgeStore,
	dialer TlsEdgeDialer,
	settings *TlsEdgeSettings,
	deps *TlsEdgeDeps,
) (*TlsEdgeService, error) {
	if deps == nil {
		deps = &TlsEdgeDeps{}
	}
	if host == nil || host.Redis == nil || host.Metrics == nil {
		return nil, errors.New("tlsedge needs a host with Redis and Metrics")
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	clock := host.ClockOrReal()
	cancelCtx, cancel := context.WithCancel(ctx)
	visitorKeys := NewTlsVisitorKeys(clock)
	metrics := newTlsEdgeMetrics(host.Metrics, settings)
	var usage *sidecar.QuotaUsageBatcher
	if host.Quota != nil {
		var err error
		usage, err = sidecar.NewQuotaUsageBatcher(cancelCtx, host, sidecar.QuotaProducerTlsEdge, settings.Usage)
		if err != nil {
			cancel()
			return nil, err
		}
	}
	self := &TlsEdgeService{
		ctx:                    cancelCtx,
		cancel:                 cancel,
		host:                   host,
		store:                  store,
		dialer:                 dialer,
		settings:               settings,
		clock:                  clock,
		metrics:                metrics,
		usage:                  usage,
		records:                newTlsConnectionRecords(store, settings, clock, metrics),
		names:                  NewTlsEdgeNames(settings.Root, clock),
		kills:                  NewTlsKillSet(clock),
		negativeCache:          newTlsNegativeCache(settings.NegativeCacheTtl, settings.NegativeCacheMaxCount, settings.NegativeAnsweredTimeout, clock),
		visitorKeys:            visitorKeys,
		caps:                   NewTlsEdgeCaps(settings, clock, visitorKeys),
		limits:                 newTlsEndpointLimitsCache(settings, host.Quota, clock),
		killWake:               make(chan struct{}, 1),
		killChangeCount:        sidecar.NewMonitorValue(uint64(0)),
		nameLoadCount:          sidecar.NewMonitorValue(uint64(0)),
		killLoadCount:          sidecar.NewMonitorValue(uint64(0)),
		visitorKeyRefreshCount: sidecar.NewMonitorValue(uint64(0)),
		killsLoaded:            sidecar.NewMonitorValue(false),
		connectionEndCount:     sidecar.NewMonitorValue(uint64(0)),
		spliceAddCount:         sidecar.NewMonitorValue(uint64(0)),
		chargeKeysLoad:         deps.ChargeKeys,
		chargeEventWake:        make(chan struct{}, 1),
		chargeSweepWake:        make(chan struct{}, 1),
		chargeKeyLoadCount:     sidecar.NewMonitorValue(uint64(0)),
		chargeSweepPassCount:   sidecar.NewMonitorValue(uint64(0)),
		chargeEventPassCount:   sidecar.NewMonitorValue(uint64(0)),
		killPendingNetworkIds:  map[sidecar.Id]bool{},
		liveListeners:          map[net.Listener]bool{},
		liveConnections:        map[net.Conn]bool{},
		networkIdSplices:       map[sidecar.Id]map[*tlsEdgeConnection]bool{},
		payerNetworkIdSplices:  map[sidecar.Id]map[*tlsEdgeConnection]bool{},
		connectionIdSplices:    map[sidecar.Id]*tlsEdgeConnection{},
		grantIdBindings:        map[sidecar.Id]map[*tlsChargeBinding]bool{},
		chargePendingGrantIds:  map[sidecar.Id]bool{},
	}
	self.leases = newTlsEdgeLeases(cancelCtx, host.Quota, usage, settings, clock, self.resetSpent)
	self.loopGroup.Add(4)
	go func() {
		defer self.loopGroup.Done()
		self.limits.run(cancelCtx)
	}()
	go self.runVisitorKeys()
	go self.runChargeMaintenance()
	go self.runChargeEvents()
	if store != nil {
		self.loopGroup.Add(3)
		go self.runNames()
		go self.runKills()
		go func() {
			defer self.loopGroup.Done()
			self.records.run(cancelCtx)
		}()
	}
	return self, nil
}

// The name map, which the connection path resolves through.
func (self *TlsEdgeService) Names() *TlsEdgeNames {
	return self.names
}

// The kill set, which the connection path checks.
func (self *TlsEdgeService) Kills() *TlsKillSet {
	return self.kills
}

// The caps, which the connection path admits through (§13.9).
func (self *TlsEdgeService) Caps() *TlsEdgeCaps {
	return self.caps
}

// The day's visitor keys, which also give a record's visitor hash (tls-3).
func (self *TlsEdgeService) VisitorKeys() *TlsVisitorKeys {
	return self.visitorKeys
}

// The network's caps as last loaded through ServiceHost.Quota.Limits, or Community's while it is cold
// (reading 11). No I/O and no wait: a cold network's load runs off the path.
func (self *TlsEdgeService) EndpointLimits(networkId sidecar.Id) *TlsEndpointLimits {
	return self.limits.Limits(networkId)
}

// Finished reads of the label map, failed or not, and a channel that closes at the next: what a host's
// test waits on before it asks Ready.
func (self *TlsEdgeService) NameLoads() (count uint64, changed chan struct{}) {
	return self.nameLoadCount.Get()
}

// Finished kill reloads, failed or not, and a channel that closes at the next.
func (self *TlsEdgeService) KillLoads() (count uint64, changed chan struct{}) {
	return self.killLoadCount.Get()
}

// Changes to the kill set, and a channel that closes at the next: how a host's test sees a key event's
// kill land with no sleep.
func (self *TlsEdgeService) KillChanges() (count uint64, changed chan struct{}) {
	return self.killChangeCount.Get()
}

// Connections that have run to their end, each counted after its result, and a channel that closes at the next:
// what a test of the composition waits on before it reads what a connection left.
func (self *TlsEdgeService) ConnectionEnds() (count uint64, changed chan struct{}) {
	return self.connectionEndCount.Get()
}

// See sidecar.Engine: the store and the dialer given, the label map's first snapshot and the custom
// hosts read, the kill switch read, and the dialer holding K clients.
func (self *TlsEdgeService) Ready() bool {
	if self.store == nil || self.dialer == nil {
		return false
	}
	closed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.closed
	}()
	if closed || !self.names.Loaded() || !self.names.CustomHostsLoaded() || !self.killsLoaded.Value() {
		return false
	}
	return self.settings.Clients <= len(self.dialer.ClientIds())
}

// Finished reads of the fleet's visitor key, failed or not, and a channel that closes at the next.
func (self *TlsEdgeService) VisitorKeyRefreshes() (count uint64, changed chan struct{}) {
	return self.visitorKeyRefreshCount.Get()
}

// Reads the fleet's daily visitor key until the engine ends: at once, then each
// VisitorKeyRefreshInterval, and at the turn of each UTC date, whichever comes first.
func (self *TlsEdgeService) runVisitorKeys() {
	defer self.loopGroup.Done()
	for {
		func() {
			callCtx, cancel := self.callContext(self.settings.RedisTimeout)
			defer cancel()
			result, _ := self.visitorKeys.Refresh(callCtx, self.host.Redis, self.settings.VisitorKeyTtl)
			self.metrics.visitorKeyRefreshes.Add(1, result)
		}()
		// armed before the pass is counted, as runNames does, for the earlier time itself (QD-1425)
		now := self.clock.Now()
		refreshAt := now.Add(self.settings.VisitorKeyRefreshInterval)
		if dayStart := self.visitorKeys.nextDayStart(now); dayStart.Before(refreshAt) {
			refreshAt = dayStart
		}
		next := sidecar.ClockAfterAt(self.clock, refreshAt)
		self.visitorKeyRefreshCount.Update(func(count uint64) uint64 { return count + 1 })
		select {
		case <-self.ctx.Done():
			return
		case <-next:
		}
	}
}

// A context ended by StoreTimeout or RedisTimeout on the engine's clock, and the call that ends it.
func (self *TlsEdgeService) callContext(timeout time.Duration) (context.Context, func()) {
	callCtx, cancel := context.WithCancel(self.ctx)
	stop := self.clock.AfterFunc(timeout, cancel)
	return callCtx, func() {
		stop()
		cancel()
	}
}

// Reads the label map until the engine ends: a snapshot first, then the changes since the view's
// serial, and a snapshot again when the restore serial moves or the serial goes back.
func (self *TlsEdgeService) runNames() {
	defer self.loopGroup.Done()
	for {
		self.loadNames()
		// armed before the pass is counted, so a wait that sees the count can move the clock past it
		next := self.clock.After(self.settings.NameReloadInterval)
		self.nameLoadCount.Update(func(count uint64) uint64 { return count + 1 })
		select {
		case <-self.ctx.Done():
			return
		case <-next:
		}
	}
}

// One read of the label map and one of the custom hosts, each applied. A failed read of either keeps
// what that one held.
func (self *TlsEdgeService) loadNames() {
	self.loadLabels()
	callCtx, cancel := self.callContext(self.settings.StoreTimeout)
	defer cancel()
	customHosts, err := self.store.CustomHosts(callCtx, self.settings.Root)
	if err != nil {
		self.metrics.customHostLoads.Add(1, tlsNameLoadResultFailed)
		return
	}
	self.names.ApplyCustomHosts(customHosts)
	self.metrics.customHostLoads.Add(1, tlsNameLoadResultSnapshot)
}

// One read of the label map, applied.
func (self *TlsEdgeService) loadLabels() {
	callCtx, cancel := self.callContext(self.settings.StoreTimeout)
	defer cancel()
	if self.names.Loaded() {
		serial, restoreSerial := self.names.Serials()
		changes, err := self.store.NamesSince(callCtx, self.settings.Root, serial)
		if err != nil || changes == nil {
			self.metrics.nameLoads.Add(1, tlsNameLoadResultFailed)
			return
		}
		if changes.RestoreSerial == restoreSerial && serial <= changes.Serial {
			self.names.Apply(changes, false)
			self.metrics.nameLoads.Add(1, tlsNameLoadResultDelta)
			return
		}
	}
	snapshot, err := self.store.NameSnapshot(callCtx, self.settings.Root)
	if err != nil || snapshot == nil {
		self.metrics.nameLoads.Add(1, tlsNameLoadResultFailed)
		return
	}
	self.names.Apply(snapshot, true)
	self.metrics.nameLoads.Add(1, tlsNameLoadResultSnapshot)
}

// Notes that a network's {tes_} hash changed, as the host's key-event subscriber reports a {tes_*}n
// event (TlsKillTriggerKeyPattern), and returns at once: the kills loop reads the hash. Never blocks and
// does no I/O, so it may be called on the shared subscriber's goroutine.
func (self *TlsEdgeService) KillChanged(networkId sidecar.Id) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.killPendingNetworkIds[networkId] = true
	}()
	select {
	case self.killWake <- struct{}{}:
	default:
	}
}

// Rereads every kill now, rows and keys, as after the host's subscriber resubscribes: what was published
// in the gap is gone, so only a full read can see it. Never blocks.
func (self *TlsEdgeService) KillsResync() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.killResyncPending = true
	}()
	select {
	case self.killWake <- struct{}{}:
	default:
	}
}

// Reads the kill switch until the engine ends: a reload at start and every KillReloadInterval, and the
// keys of the networks KillChanged named in between. A key read that fails stays pending and is tried
// again after KillRetryDelay. No reload or key read starts once the engine has ended, a wake or a timer
// taken as it ended included, so none fails on the dead context to be counted.
func (self *TlsEdgeService) runKills() {
	defer self.loopGroup.Done()
	nextReload := self.clock.Now()
	// a reload that fails is tried again sooner than the cadence, backing off to it
	failedReloadCount := 0
	// select takes any of its ready cases at random: a wake or a timer taken as the engine ended reads as the end
	for self.ctx.Err() == nil {
		now := self.clock.Now()
		resync := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			resync := self.killResyncPending
			self.killResyncPending = false
			return resync
		}()
		reloaded := false
		if resync || !now.Before(nextReload) {
			reloadWait := self.settings.KillReloadInterval
			if self.reloadKills() {
				failedReloadCount = 0
			} else {
				reloadWait = min(reloadWait, self.settings.KillRetryDelay<<min(failedReloadCount, 16))
				failedReloadCount += 1
			}
			nextReload = self.clock.Now().Add(reloadWait)
			reloaded = true
		}
		pendingNetworkIds := func() []sidecar.Id {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			networkIds := []sidecar.Id{}
			for networkId := range self.killPendingNetworkIds {
				networkIds = append(networkIds, networkId)
			}
			clear(self.killPendingNetworkIds)
			return networkIds
		}()
		failedNetworkIds := []sidecar.Id{}
		for _, networkId := range pendingNetworkIds {
			if !self.readKillKey(networkId) {
				failedNetworkIds = append(failedNetworkIds, networkId)
			}
		}
		// the next reload, or a failed read's retry KillRetryDelay on where that is sooner: a wait for the earlier
		// time itself (QD-1425)
		wakeAt := nextReload
		if 0 < len(failedNetworkIds) {
			func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				for _, networkId := range failedNetworkIds {
					self.killPendingNetworkIds[networkId] = true
				}
			}()
			if retryAt := self.clock.Now().Add(self.settings.KillRetryDelay); retryAt.Before(wakeAt) {
				wakeAt = retryAt
			}
		}
		// armed before the reload is counted, as runNames does
		next := sidecar.ClockAfterAt(self.clock, wakeAt)
		if reloaded {
			self.killLoadCount.Update(func(count uint64) uint64 { return count + 1 })
		}
		select {
		case <-self.ctx.Done():
		case <-self.killWake:
		case <-next:
		}
	}
}

// One reload: every row, then the hash of every network a row or an earlier read names. The set is
// loaded once the rows and each of those hashes have been read in one pass. Returns whether every read
// answered.
func (self *TlsEdgeService) reloadKills() bool {
	rows, err := func() ([]*sidecar.TlsSuspendArgs, error) {
		callCtx, cancel := self.callContext(self.settings.StoreTimeout)
		defer cancel()
		return self.store.Suspensions(callCtx)
	}()
	if err != nil {
		self.metrics.killLoads.Add(1, tlsKillLoadResultRowsFailed)
		return false
	}
	self.metrics.killLoads.Add(1, tlsKillLoadResultRows)
	if changedNetworkIds := self.kills.SetRows(rows); 0 < len(changedNetworkIds) {
		self.resetKilled(changedNetworkIds)
		self.killChangeCount.Update(func(count uint64) uint64 { return count + 1 })
	}
	complete := true
	for _, networkId := range self.kills.NetworkIds() {
		if !self.readKillKey(networkId) {
			complete = false
		}
	}
	if complete {
		self.killsLoaded.Set(true)
	}
	return complete
}

// Reads one network's {tes_} hash into the set. False when Redis did not answer, which changes nothing.
func (self *TlsEdgeService) readKillKey(networkId sidecar.Id) bool {
	callCtx, cancel := self.callContext(self.settings.RedisTimeout)
	defer cancel()
	testHookBarrier("tlsedge.kill_read.before", networkId.String())
	fieldValues, err := self.host.Redis.HashGetAll(callCtx, sidecar.TlsKillKey(networkId))
	if err != nil {
		self.metrics.killLoads.Add(1, tlsKillLoadResultKeyFailed)
		return false
	}
	self.metrics.killLoads.Add(1, tlsKillLoadResultKey)
	if self.kills.SetKey(networkId, fieldValues) {
		self.resetKilled([]sidecar.Id{networkId})
		self.killChangeCount.Update(func(count uint64) uint64 { return count + 1 })
	}
	testHookBarrier("tlsedge.kill_read.after", networkId.String())
	return true
}

// The port a listener accepts on, 0 when its address is not TCP.
func tlsEdgeListenerPort(listener net.Listener) int {
	if address, ok := listener.Addr().(*net.TCPAddr); ok {
		return address.Port
	}
	return 0
}

// See sidecar.StreamEngine. Refuses a listener on any port but 443, 8443, 8883 and 5671 (owner
// decisions 68 and 121) before accepting anything, and otherwise accepts until the listener or the
// engine closes. The host's PROXY listener has already taken each connection's header off.
func (self *TlsEdgeService) Serve(listener net.Listener) error {
	port := tlsEdgeListenerPort(listener)
	if !tlsEdgePortServed(port) {
		return fmt.Errorf("%w: port %d", ErrTlsEdgePort, port)
	}
	defer listener.Close()
	added := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || self.draining {
			return false
		}
		self.liveListeners[listener] = true
		return true
	}()
	if !added {
		return nil
	}
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.liveListeners, listener)
	}()
	for {
		conn, err := listener.Accept()
		if err != nil {
			stopped := func() bool {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				return self.closed || self.draining
			}()
			if stopped || errors.Is(err, net.ErrClosed) {
				return nil
			}
			// as net/http's Serve does: descriptors run out and peers reset mid-accept, and neither
			// ends a listener
			var netError net.Error
			if !errors.As(err, &netError) || !netError.Temporary() {
				return err
			}
			self.metrics.acceptFailures.Add(1)
			if self.ctx.Err() != nil {
				return nil
			}
			select {
			case <-self.ctx.Done():
			case <-self.clock.After(self.settings.AcceptRetryDelay):
			}
			// select takes either of two ready cases at random: a retry's timer taken as the engine ended reads as
			// the end, so no connection is accepted and served past it
			if self.ctx.Err() != nil {
				return nil
			}
			continue
		}
		admitted := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.closed || self.draining {
				return false
			}
			self.liveConnections[conn] = true
			self.connectionGroup.Add(1)
			return true
		}()
		if !admitted {
			conn.Close()
			continue
		}
		go func() {
			defer self.connectionGroup.Done()
			defer func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				delete(self.liveConnections, conn)
			}()
			self.serveConnection(conn, port)
		}()
	}
}
