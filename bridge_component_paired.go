//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"sync"
	"time"
)

// The Sidecar's source of verified island reach answers and local unpairing refusals.
type BridgePairingSource interface {
	PairedBridgeStorageMode() StorageMode
	PairedPeers() []PairedPeer
	IslandPairReach(ctx context.Context, peerId Id) (*PairReach, error)
	IslandPairingPeerRefused(peerId Id) bool
	AddEventCallback(callback SidecarEventFunction) func()
}

// A versioned runtime limit. The sink takes it without waiting on posture I/O or calling the component back.
type bridgePairedReachSink interface {
	SetLocalReachRefusals(version uint64, sidecars []Id, pending bool)
}

// Fetches reach answers on its own goroutine, leaving the bridge's compile free to take entries and denials.
type bridgeComponentPaired struct {
	networkId   Id
	log         Logger
	source      BridgePairingSource
	wake        chan struct{}
	changed     chan time.Time
	done        chan struct{}
	fenceWake   chan struct{}
	fenceDone   chan struct{}
	removeEvent func()

	observeLock sync.Mutex
	stateLock   sync.Mutex
	answers     map[Id]*BridgePairedPeer
	cancelPass  context.CancelFunc
	// The answers that must stay narrowed until a matching compile installs. The first revision fences restored state.
	fenceRevision uint64
	fenceAll      bool
	fencePeers    map[Id]bool
	localRefusals map[Id]bool
	installing    []Id
	// The devices whose silence was logged, once until each answers again. The worker's own, under no lock.
	silent map[Id]bool
	// The last mode reported by a storage event, or the mode at construction before one arrives.
	storageMode StorageMode
}

// Subscribes to storage changes and starts the reach worker for this component's lifetime.
func (self *BridgeComponent) startPairedReach() *bridgeComponentPaired {
	mode := self.args.Pairing.PairedBridgeStorageMode()
	paired := &bridgeComponentPaired{
		networkId:     self.args.NetworkId,
		log:           self.log,
		silent:        map[Id]bool{},
		source:        self.args.Pairing,
		wake:          make(chan struct{}, 1),
		changed:       make(chan time.Time, 1),
		done:          make(chan struct{}),
		fenceWake:     make(chan struct{}, 1),
		fenceDone:     make(chan struct{}),
		answers:       map[Id]*BridgePairedPeer{},
		fenceRevision: 1,
		fenceAll:      mode != StorageModeHosted,
		fencePeers:    map[Id]bool{},
		storageMode:   mode,
	}
	paired.removeEvent = paired.source.AddEventCallback(func(event SidecarEvent) {
		if event.Kind != SidecarEventStorage || event.Storage == nil {
			return
		}
		// The publisher checks local state even while a remote ask or a compile waits.
		paired.requestFence()
		paired.refresh()
	})
	go paired.run(self.ctx, self.clock, self.settings)
	return paired
}

// Discards answers and cancels the in-flight pass at a client generation or storage mode change.
func (self *bridgeComponentPaired) invalidate(at time.Time) {
	self.stateLock.Lock()
	self.invalidateWithLock(self.storageMode != StorageModeHosted)
	self.stateLock.Unlock()
	self.requestCompile(at)
	self.refresh()
}

// A storage mode transition invalidates both the admitted peer snapshot and its current pass.
func (self *bridgeComponentPaired) setMode(mode StorageMode, at time.Time) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.storageMode == mode {
		return false
	}
	self.storageMode = mode
	self.invalidateWithLock(true)
	self.requestCompile(at)
	self.refresh()
	return true
}

// Clears every answer and invalidates results from the pass that was already in flight.
func (self *bridgeComponentPaired) invalidateWithLock(holdAll bool) {
	if self.cancelPass != nil {
		self.cancelPass()
	}
	clear(self.answers)
	clear(self.localRefusals)
	self.fenceRevision++
	self.fenceAll = self.fenceAll || holdAll
	clear(self.fencePeers)
}

// The reach proof revision a compile must still match when it installs its state.
func (self *bridgeComponentPaired) revision() uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.fenceRevision
}

// The bit-5 subjects of an exact verified state, in sidecar order.
func bridgePairedSidecars(state *ConfigState) []Id {
	var peers []Id
	for _, sidecarId := range state.SidecarIds() {
		if configRowPaired(state.SidecarRow(sidecarId)) {
			peers = append(peers, sidecarId)
		}
	}
	return peers
}

// Marks the verified paired IDs an in-flight SetState could install after a generation change. A newer hold then
// covers that write as well as the state the device currently holds.
func (self *bridgeComponentPaired) beginInstall(revision uint64, state *ConfigState) bool {
	peers := bridgePairedSidecars(state)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if revision != self.fenceRevision {
		return false
	}
	self.installing = peers
	return true
}

// Releases the hold associated with a successfully installed compile of the same proof revision.
func (self *bridgeComponentPaired) installed(revision uint64, sink bridgePairedReachSink) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if revision != self.fenceRevision {
		return false
	}
	self.fenceAll = false
	clear(self.fencePeers)
	self.installing = nil
	// The release follows its hold, but precedes every subsequent revision at the sink.
	sink.SetLocalReachRefusals(revision*2+1, nil, false)
	return true
}

// Refreshes the local refusals from the current authenticated admissions. A pending unpair can hold even while the
// worker is blocked on a remote ask and the compiler cannot read the config head.
func (self *bridgeComponentPaired) observeLocalRefusals(state *ConfigState, mode StorageMode, at time.Time) {
	self.observeLock.Lock()
	defer self.observeLock.Unlock()
	if state == nil || mode != StorageModeIsland {
		return
	}
	refusals := map[Id]bool{}
	for _, sidecarId := range state.SidecarIds() {
		if configRowPaired(state.SidecarRow(sidecarId)) && self.source.IslandPairingPeerRefused(sidecarId) {
			refusals[sidecarId] = true
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if maps.Equal(self.localRefusals, refusals) {
		return
	}
	for sidecarId := range refusals {
		if !self.localRefusals[sidecarId] {
			self.fencePeers[sidecarId] = true
			delete(self.answers, sidecarId)
		}
	}
	self.localRefusals = refusals
	self.fenceRevision++
	self.requestCompile(at)
}

// Publishes restrictions independently of head reads and posture writes on the compiler's goroutine.
func (self *BridgeComponent) publishPairedRefusals() {
	defer close(self.paired.fenceDone)
	for self.ctx.Err() == nil {
		select {
		case <-self.ctx.Done():
			return
		case <-self.paired.fenceWake:
			self.holdPairedReach(self.currentSink())
		}
	}
}

// Holds stale paired reach until a matching compile succeeds. After a generation change the installed state's
// exact verified rows identify the paired subjects.
func (self *BridgeComponent) holdPairedReach(sink BridgeStateSink) (uint64, bool) {
	if self.paired == nil || sink == nil {
		return 0, false
	}
	log := self.args.Config.Log()
	at := self.clock.Now()
	mode := self.paired.source.PairedBridgeStorageMode()
	self.paired.setMode(mode, at)
	if log != nil {
		self.paired.observeLocalRefusals(log.State(), mode, at)
	}
	self.paired.stateLock.Lock()
	revision, all := self.paired.fenceRevision, self.paired.fenceAll
	peers := slices.Collect(maps.Keys(self.paired.fencePeers))
	if all {
		peers = append(peers, self.paired.installing...)
	}
	self.paired.stateLock.Unlock()
	reachSink := sink.(bridgePairedReachSink)
	if all {
		if pin := sink.Decision().StatePin; pin != nil {
			if log == nil {
				reachSink.SetLocalReachRefusals(revision*2, nil, true)
				return revision, true
			}
			state, err := log.StateAt(pin)
			if err != nil {
				reachSink.SetLocalReachRefusals(revision*2, nil, true)
				return revision, true
			}
			peers = append(peers, bridgePairedSidecars(state)...)
		}
	}
	slices.SortFunc(peers, Id.Cmp)
	reachSink.SetLocalReachRefusals(revision*2, slices.Compact(peers), false)
	return revision, len(peers) != 0
}

// Queues a refresh, coalescing with one already waiting.
func (self *bridgeComponentPaired) refresh() {
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// Notifies the independent publisher of a possible local reach restriction.
func (self *bridgeComponentPaired) requestFence() {
	select {
	case self.fenceWake <- struct{}{}:
	default:
	}
}

// Queues a compile after a reach answer or a local pairing decision changes.
func (self *bridgeComponentPaired) requestCompile(at time.Time) {
	self.requestFence()
	select {
	case self.changed <- at:
	default:
	}
}

// Refreshes the answer cache until the component ends. Only island mode asks paired devices.
func (self *bridgeComponentPaired) run(ctx context.Context, clock Clock, settings *BridgeComponentSettings) {
	defer close(self.done)
	timeout, interval := settings.PairedReachTimeout, settings.PairedReachRefreshInterval
	defaults := DefaultBridgeComponentSettings()
	if timeout <= 0 {
		timeout = defaults.PairedReachTimeout
	}
	if interval <= 0 {
		interval = defaults.PairedReachRefreshInterval
	}
	for ctx.Err() == nil {
		pass, cancel := context.WithCancel(ctx)
		self.stateLock.Lock()
		self.cancelPass = cancel
		self.stateLock.Unlock()
		mode := self.source.PairedBridgeStorageMode()
		self.setMode(mode, clock.Now())
		island := mode == StorageModeIsland
		var peers []PairedPeer
		if island && pass.Err() == nil {
			peers = self.source.PairedPeers()
		}
		self.dropMissing(pass, clock.Now(), peers)
		self.fetch(pass, clock, timeout, peers)
		cancel()
		if ctx.Err() != nil {
			return
		}
		var stop func() bool
		if island {
			stop = clock.AfterFunc(interval, self.refresh)
		}
		select {
		case <-self.wake:
		case <-ctx.Done():
		}
		if stop != nil {
			stop()
		}
	}
}

// Removes devices absent from the current admission list before asking any peer.
func (self *bridgeComponentPaired) dropMissing(ctx context.Context, at time.Time, peers []PairedPeer) {
	standing := make(map[Id]bool, len(peers))
	for _, peer := range peers {
		standing[peer.SidecarId] = true
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if ctx.Err() != nil {
		return
	}
	before := len(self.answers)
	maps.DeleteFunc(self.answers, func(peerId Id, _ *BridgePairedPeer) bool {
		if standing[peerId] {
			return false
		}
		self.fenceRevision++
		self.fencePeers[peerId] = true
		return true
	})
	if len(self.answers) != before {
		self.requestCompile(at)
	}
}

// Each ask updates its own answer, including removing a failed answer before the next peer's ask begins.
func (self *bridgeComponentPaired) fetch(ctx context.Context, clock Clock, timeout time.Duration, peers []PairedPeer) {
	for _, peer := range peers {
		if ctx.Err() != nil {
			return
		}
		at := clock.Now()
		ask, cancel := context.WithCancel(ctx)
		stop := clock.AfterFunc(timeout, cancel)
		reach, err := self.source.IslandPairReach(ask, peer.SidecarId)
		stop()
		if err != nil || ask.Err() != nil {
			reach = nil
			if !self.silent[peer.SidecarId] && ctx.Err() == nil {
				self.silent[peer.SidecarId] = true
				self.log.Warningf("[bridge]%s the paired device %s did not answer its reach: %v", self.networkId, peer.SidecarId, cmp.Or(err, ask.Err()))
			}
		} else {
			delete(self.silent, peer.SidecarId)
		}
		cancel()
		self.recordAnswer(ctx, at, peer.SidecarId, BridgePairedPeerOf(peer.SidecarId, reach))
	}
}

// Records a result from the current pass and schedules its compile under the same lock as invalidation.
func (self *bridgeComponentPaired) recordAnswer(ctx context.Context, at time.Time, peerId Id, answer *BridgePairedPeer) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if ctx.Err() != nil {
		return
	}
	if self.localRefusals[peerId] {
		answer = nil
	}
	previous := self.answers[peerId]
	if previous == answer || previous != nil && answer != nil && sameBridgePairedPeer(previous, answer) {
		return
	}
	if previous != nil {
		self.fenceRevision++
		self.fencePeers[peerId] = true
	}
	if answer == nil {
		delete(self.answers, peerId)
	} else {
		self.answers[peerId] = answer
	}
	self.requestCompile(at)
}

// The daemon's cached paired reach answers for the status listing. The returned answers are immutable.
func (self *BridgeComponent) PairedReachAnswers() []*BridgePairedPeer {
	if self.paired == nil || self.paired.source.PairedBridgeStorageMode() != StorageModeIsland {
		return nil
	}
	return self.paired.reachAnswers()
}

// Reads the cached answers and applies current local refusals, including during a refresh.
func (self *bridgeComponentPaired) reachAnswers() []*BridgePairedPeer {
	self.stateLock.Lock()
	answers := slices.Collect(maps.Values(self.answers))
	self.stateLock.Unlock()
	answers = slices.DeleteFunc(answers, func(peer *BridgePairedPeer) bool {
		return self.source.IslandPairingPeerRefused(peer.SidecarId)
	})
	slices.SortFunc(answers, func(a, b *BridgePairedPeer) int { return a.SidecarId.Cmp(b.SidecarId) })
	return answers
}

// The island's current mode and refusals narrow the cached answers and inbound subjects on every compile.
func (self *BridgeComponent) pairedCompileLocal(state *ConfigState, local *BridgeCompileLocal) {
	if self.paired == nil {
		return
	}
	bridgePairedLocal(self.paired.source, self.paired.reachAnswers, state, local)
}

// The paired half of a compile's local facts, under the storage mode source tells: the tier, the answers held on an
// island alone, and the paired admissions no reach comes from now. The daemon's component and an app's private window
// (sidecar_new_connect_page_overlay.go) compile it alike, so the two agree on a paired device's one link.
func bridgePairedLocal(source BridgePairingSource, answers func() []*BridgePairedPeer, state *ConfigState, local *BridgeCompileLocal) {
	mode := source.PairedBridgeStorageMode()
	local.Community = mode == StorageModeIsland || mode == StorageModeNetwork
	local.StorageModeUnverified = mode == ""
	if mode == StorageModeHosted {
		return
	}
	if mode == StorageModeIsland {
		local.PairedPeers = answers()
	}
	for _, sidecarId := range state.SidecarIds() {
		if configRowPaired(state.SidecarRow(sidecarId)) &&
			(mode != StorageModeIsland || source.IslandPairingPeerRefused(sidecarId)) {
			local.RefusedPairedPeers = append(local.RefusedPairedPeers, sidecarId)
		}
	}
}
