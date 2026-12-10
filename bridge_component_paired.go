//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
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

// Fetches reach answers on its own goroutine, leaving the bridge's compile free to take entries and denials.
type bridgeComponentPaired struct {
	source      BridgePairingSource
	wake        chan struct{}
	changed     chan time.Time
	done        chan struct{}
	removeEvent func()

	stateLock sync.Mutex
	answers   []*BridgePairedPeer
	// The last mode reported by a storage event, or the mode at construction before one arrives.
	storageMode StorageMode
}

// Subscribes to storage changes and starts the reach worker for this component's lifetime.
func (self *BridgeComponent) startPairedReach() *bridgeComponentPaired {
	paired := &bridgeComponentPaired{
		source:      self.args.Pairing,
		wake:        make(chan struct{}, 1),
		changed:     make(chan time.Time, 1),
		done:        make(chan struct{}),
		storageMode: self.args.Pairing.StorageMode(),
	}
	paired.removeEvent = paired.source.AddEventCallback(func(event SidecarEvent) {
		if event.Kind != SidecarEventStorage || event.Storage == nil {
			return
		}
		mode := StorageMode(event.Storage.Mode)
		paired.stateLock.Lock()
		wasHosted := paired.storageMode == StorageModeHosted
		paired.storageMode = mode
		paired.stateLock.Unlock()
		if wasHosted && mode == StorageModeHosted {
			return
		}
		// A local unpairing or designation must affect the next compile even while a remote ask waits.
		paired.requestCompile(self.clock.Now())
		paired.refresh()
	})
	go paired.run(self.ctx, self.clock, self.settings)
	return paired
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
		at := clock.Now()
		island := self.source.StorageMode() == StorageModeIsland
		var answers []*BridgePairedPeer
		if island {
			answers = self.fetch(ctx, clock, timeout)
		}
		slices.SortFunc(answers, func(a, b *BridgePairedPeer) int { return a.SidecarId.Cmp(b.SidecarId) })
		self.stateLock.Lock()
		changed := !slices.EqualFunc(self.answers, answers, sameBridgePairedPeer)
		self.answers = answers
		self.stateLock.Unlock()
		if changed {
			self.requestCompile(at)
		}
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

// Asks each admitted paired device for its verified reach answer within the per-device timeout.
func (self *bridgeComponentPaired) fetch(ctx context.Context, clock Clock, timeout time.Duration) []*BridgePairedPeer {
	var answers []*BridgePairedPeer
	for _, peer := range self.source.PairedPeers() {
		if ctx.Err() != nil {
			return nil
		}
		ask, cancel := context.WithCancel(ctx)
		stop := clock.AfterFunc(timeout, cancel)
		reach, err := self.source.IslandPairReach(ask, peer.SidecarId)
		stop()
		cancel()
		if err == nil && reach != nil {
			answers = append(answers, BridgePairedPeerOf(peer.SidecarId, reach))
		}
	}
	return answers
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
	answers := slices.Clone(self.answers)
	self.stateLock.Unlock()
	return slices.DeleteFunc(answers, func(peer *BridgePairedPeer) bool {
		return self.source.IslandPairingPeerRefused(peer.SidecarId)
	})
}

// The island's current mode and refusals narrow the cached answers and inbound subjects on every compile.
func (self *BridgeComponent) pairedCompileLocal(state *ConfigState, local *BridgeCompileLocal) {
	if self.paired == nil {
		return
	}
	mode := self.paired.source.StorageMode()
	local.Community = mode == StorageModeIsland || mode == StorageModeNetwork
	if !local.Community {
		return
	}
	if mode == StorageModeIsland {
		local.PairedPeers = self.paired.reachAnswers()
	}
	for _, sidecarId := range state.SidecarIds() {
		if configRowPaired(state.SidecarRow(sidecarId)) &&
			(mode == StorageModeNetwork || self.paired.source.IslandPairingPeerRefused(sidecarId)) {
			local.RefusedPairedPeers = append(local.RefusedPairedPeers, sidecarId)
		}
	}
}
