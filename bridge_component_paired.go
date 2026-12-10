//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"maps"
	"slices"
	"sync"
	"time"
)

// The Sidecar's source of verified island reach answers and local unpairing refusals.
type BridgePairingSource interface {
	StorageMode() StorageMode
	PairedPeers() []PairedPeer
	IslandPairReach(ctx context.Context, peerId Id) (*PairReach, error)
	IslandPairingPeerRefused(peerId Id) bool
	AddEventCallback(callback SidecarEventFunction) func()
}

// The daemon role can narrow its live bridge while a restored or previous generation's state remains installed.
type bridgePairedReachSink interface {
	SetLocalReachRefusals(sidecars []Id, pending bool)
}

// Fetches reach answers on its own goroutine, leaving the bridge's compile free to take entries and denials.
type bridgeComponentPaired struct {
	source      BridgePairingSource
	wake        chan struct{}
	changed     chan time.Time
	done        chan struct{}
	removeEvent func()

	stateLock  sync.Mutex
	answers    map[Id]*BridgePairedPeer
	cancelPass context.CancelFunc
	// The answers that must stay narrowed until a matching compile installs. The first revision fences restored state.
	fenceRevision uint64
	fenceAll      bool
	fencePeers    map[Id]bool
	// The last mode reported by a storage event, or the mode at construction before one arrives.
	storageMode StorageMode
}

// Subscribes to storage changes and starts the reach worker for this component's lifetime.
func (self *BridgeComponent) startPairedReach() *bridgeComponentPaired {
	paired := &bridgeComponentPaired{
		source:        self.args.Pairing,
		wake:          make(chan struct{}, 1),
		changed:       make(chan time.Time, 1),
		done:          make(chan struct{}),
		answers:       map[Id]*BridgePairedPeer{},
		fenceRevision: 1,
		fenceAll:      true,
		fencePeers:    map[Id]bool{},
		storageMode:   self.args.Pairing.StorageMode(),
	}
	paired.removeEvent = paired.source.AddEventCallback(func(event SidecarEvent) {
		if event.Kind != SidecarEventStorage || event.Storage == nil {
			return
		}
		mode := StorageMode(event.Storage.Mode)
		at := self.clock.Now()
		if paired.setMode(mode, at) {
			return
		}
		if mode == StorageModeHosted {
			return
		}
		// A local unpairing or designation must affect the next compile even while a remote ask waits.
		paired.requestCompile(at)
		paired.refresh()
	})
	go paired.run(self.ctx, self.clock, self.settings)
	return paired
}

// Discards answers and cancels the in-flight pass at a client generation or storage mode change.
func (self *bridgeComponentPaired) invalidate(at time.Time) {
	self.stateLock.Lock()
	self.invalidateWithLock()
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
	self.invalidateWithLock()
	self.requestCompile(at)
	self.refresh()
	return true
}

// Clears every answer and invalidates results from the pass that was already in flight.
func (self *bridgeComponentPaired) invalidateWithLock() {
	if self.cancelPass != nil {
		self.cancelPass()
	}
	clear(self.answers)
	self.fenceRevision++
	self.fenceAll = true
	clear(self.fencePeers)
}

// The reach proof revision a compile must still match when it installs its state.
func (self *bridgeComponentPaired) revision() uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.fenceRevision
}

// Releases the hold associated with a successfully installed compile of the same proof revision.
func (self *bridgeComponentPaired) installed(revision uint64) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if revision != self.fenceRevision {
		return false
	}
	self.fenceAll = false
	clear(self.fencePeers)
	return true
}

// On the component's run goroutine, holds stale paired reach in the installed posture until a matching compile
// succeeds. After a generation change, the installed state's exact verified rows identify the paired subjects.
func (self *BridgeComponent) holdPairedReach(sink BridgeStateSink) uint64 {
	if self.paired == nil || sink == nil {
		return 0
	}
	self.paired.stateLock.Lock()
	revision, all := self.paired.fenceRevision, self.paired.fenceAll
	if revision == self.pairedFenceRevision {
		self.paired.stateLock.Unlock()
		return revision
	}
	peers := slices.Collect(maps.Keys(self.paired.fencePeers))
	self.paired.stateLock.Unlock()
	self.pairedFenceRevision = revision
	reachSink := sink.(bridgePairedReachSink)
	if !all {
		slices.SortFunc(peers, Id.Cmp)
		reachSink.SetLocalReachRefusals(peers, false)
		self.pairedFenceHeld = len(peers) != 0
		return revision
	}
	pin := sink.Decision().StatePin
	if pin == nil {
		reachSink.SetLocalReachRefusals(nil, false)
		self.pairedFenceHeld = false
		return revision
	}
	if log := self.args.Config.Log(); log != nil {
		if state, err := log.StateAt(pin); err == nil {
			var paired []Id
			for _, sidecarId := range state.SidecarIds() {
				if configRowPaired(state.SidecarRow(sidecarId)) {
					paired = append(paired, sidecarId)
				}
			}
			reachSink.SetLocalReachRefusals(paired, false)
			self.pairedFenceHeld = len(paired) != 0
			return revision
		}
	}
	reachSink.SetLocalReachRefusals(nil, true)
	self.pairedFenceHeld = true
	return revision
}

// Queues a refresh, coalescing with one already waiting.
func (self *bridgeComponentPaired) refresh() {
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// Queues a compile after a reach answer or a local pairing decision changes.
func (self *bridgeComponentPaired) requestCompile(at time.Time) {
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
		mode := self.source.StorageMode()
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
	if self.paired == nil || self.paired.source.StorageMode() != StorageModeIsland {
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
	mode := self.paired.source.StorageMode()
	local.Community = mode == StorageModeIsland || mode == StorageModeNetwork
	if mode == StorageModeIsland {
		local.PairedPeers = self.paired.reachAnswers()
	}
	for _, sidecarId := range state.SidecarIds() {
		if configRowPaired(state.SidecarRow(sidecarId)) &&
			(mode != StorageModeIsland || self.paired.source.IslandPairingPeerRefused(sidecarId)) {
			local.RefusedPairedPeers = append(local.RefusedPairedPeers, sidecarId)
		}
	}
}
