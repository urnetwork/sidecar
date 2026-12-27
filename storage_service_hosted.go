//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// How long a store whose log went to the hosted store serves its peers after it last heard from there: 5 minutes. A
// device or person removed meanwhile is removed in that log alone.
const storageHostedLogStaleAfter = 5 * time.Minute

// Whether err is api's word that it doesn't hold the network's log: 409 local_store.
func storageLogNotAtHosted(err error) bool {
	var apiError *SidecarApiError
	return errors.As(err, &apiError) && apiError.Status == 409 && apiError.Code == storageLogLocalCode
}

// The store has not read the hosted log lately, so it serves its own device alone.
var errStorageHostedLogStale = errors.New("the store has not read the network's log lately")

// The hosted store's answer about the log, for the sequencer's Hosted hook, noted where the log is there.
func (self *StorageService) hostedLogAnswer(ask func(ctx context.Context, genesisSha256 []byte) (ConfigHostedLog, error)) func(context.Context, Id, [sha256.Size]byte) (ConfigHostedLog, error) {
	if ask == nil {
		return nil
	}
	return func(ctx context.Context, id Id, genesisSha256 [sha256.Size]byte) (ConfigHostedLog, error) {
		answer, err := ask(ctx, genesisSha256[:])
		if err == nil && answer.State == ConfigHostedLogHeld {
			self.noteLogAtHosted()
		}
		return answer, err
	}
}

// The network's log is at the hosted service by now; whoever waits for that is woken once.
func (self *StorageService) noteLogAtHosted() {
	if !self.logAtHosted.Swap(true) {
		self.WakeHosted()
	}
}

// See StorageHeld.
func (self *StorageService) LogAtHosted() bool {
	return self.logAtHosted.Load()
}

// See StorageHeld.
func (self *StorageService) HostedWoken() <-chan struct{} {
	return self.hostedWake
}

// See StorageHeld.
func (self *StorageService) WakeHosted() {
	select {
	case self.hostedWake <- struct{}{}:
	default:
	}
}

// Whether the store's log stopped for the hosted store, and the move it went by.
func (self *StorageService) HostedLogMove(ctx context.Context) (Id, bool, error) {
	moved, err := self.sequencer.HandedOff(ctx, self.networkId)
	if err != nil || moved == nil || moved.HolderId != (Id{}) {
		return Id{}, false, err
	}
	return moved.MigrationId, true, nil
}

// Asks where the store's log is (ConfigSequencer.AskHosted). The store judges by its own log again only where the
// answer is that it is here: a question that failed, or whose answer could not be written down, changes nothing.
func (self *StorageService) AskHostedLog(ctx context.Context) error {
	if err := self.sequencer.AskHosted(ctx, self.networkId); err != nil {
		return err
	}
	self.logAtHostedLock.Lock()
	defer self.logAtHostedLock.Unlock()
	_, moved, err := self.HostedLogMove(ctx)
	switch {
	case err != nil:
	case moved:
		// also a log that went on elsewhere after it was there, which its hook alone could not tell
		self.noteLogAtHosted()
	default:
		self.logAtHosted.Store(false)
	}
	return err
}

// Stops the store's log at tip for the hosted store (ConfigSequencer.StopForHosted). The store goes on serving its
// repos.
func (self *StorageService) StopLogForHosted(ctx context.Context, sourceId Id, migrationId Id, tip *bridge.AuthPin) error {
	self.logAtHostedLock.Lock()
	defer self.logAtHostedLock.Unlock()
	if err := self.sequencer.StopForHosted(ctx, self.networkId, sourceId, migrationId, tip); err != nil {
		return err
	}
	if !self.logAtHosted.Load() {
		// nobody appends until the hosted store has the log, so what this store judges by is the newest there is. A stop
		// from an earlier run says nothing of that: the log may have gone on there since
		self.hostedLogHeard()
	}
	self.noteLogAtHosted()
	return nil
}

// Stops the store's log at its tip for the hosted store, whose own copy of it ends at from
// (ConfigSequencer.StopForHostedPast). The store goes on serving its repos.
func (self *StorageService) StopLogForHostedPast(ctx context.Context, sourceId Id, migrationId Id, from *bridge.AuthPin) error {
	self.logAtHostedLock.Lock()
	defer self.logAtHostedLock.Unlock()
	if err := self.sequencer.StopForHostedPast(ctx, self.networkId, sourceId, migrationId, from); err != nil {
		return err
	}
	if !self.logAtHosted.Load() {
		// see StopLogForHosted
		self.hostedLogHeard()
	}
	self.noteLogAtHosted()
	return nil
}

// Lets the store's log go on after api ended the reservation it stopped for (ConfigSequencer.TakeBackFromHosted).
func (self *StorageService) TakeBackLog(ctx context.Context, migrationId Id) error {
	self.logAtHostedLock.Lock()
	defer self.logAtHostedLock.Unlock()
	if err := self.sequencer.TakeBackFromHosted(ctx, self.networkId, migrationId); err != nil {
		return err
	}
	self.logAtHosted.Store(false)
	self.logTicks.Start()
	return nil
}

// Writes the store's log as from, the zero id for api, gave it back (ConfigSequencer.TakeRunBack): it goes on here.
func (self *StorageService) TakeRunBack(ctx context.Context, run *ConfigAdoptedRun, from Id) error {
	self.logAtHostedLock.Lock()
	defer self.logAtHostedLock.Unlock()
	if err := self.sequencer.TakeRunBack(ctx, self.networkId, run, from); err != nil {
		return err
	}
	self.logAtHosted.Store(false)
	self.logTicks.Start()
	return nil
}

// Lets the store's log go on at the tip it stopped at, where the store it was to go to refused it
// (ConfigSequencer.ContinueMoved).
func (self *StorageService) ContinueLog(ctx context.Context) error {
	self.logAtHostedLock.Lock()
	defer self.logAtHostedLock.Unlock()
	if err := self.sequencer.ContinueMoved(ctx, self.networkId); err != nil {
		return err
	}
	self.logAtHosted.Store(false)
	self.logTicks.Start()
	return nil
}

// Reads on where the log went (ConfigSequencer.FollowHosted) and has the store's gate judge by it. Before the hosted
// store has the log, the store judges by its own tip, which nobody appends past.
func (self *StorageService) FollowHostedLog(ctx context.Context, args *ConfigLogFollowArgs) error {
	state, err := self.sequencer.FollowHosted(ctx, self.networkId, args)
	if errors.Is(err, ErrConfigNotYetHosted) {
		self.hostedLogHeard()
		return nil
	}
	if err != nil {
		return err
	}
	version := state.Pin().GetVersion()
	if !self.states.holds(self.networkId, version) && !self.followGate(ctx, version) {
		return errStorageGateBehind
	}
	self.hints.HintTeam(version, uint32(protocol.MessageType_AUTHORITY_HEAD_CHANGED))
	if err := self.askMovedRepos(ctx, state); err != nil {
		return err
	}
	self.hostedLogHeard()
	return nil
}

// Notes that the store judges by the newest log there is now.
func (self *StorageService) hostedLogHeard() {
	now := self.clock.Now()
	self.hostedHeardAt.Store(&now)
}

// Whether the store may serve a peer by the log it has: a log that went to the hosted store is no measure once it was
// not read there for storageHostedLogStaleAfter, by the wall clock too, since the other stands still while a device
// sleeps. The holder's own sidecar is served whatever its age.
func (self *StorageService) hostedLogServes(peer *StoragePeer) bool {
	if peer.InProcess || !self.logAtHosted.Load() {
		return true
	}
	heardAt := self.hostedHeardAt.Load()
	return heardAt != nil && !sessionLeaseElapsed(*heardAt, self.clock.Now(), heardAt.Add(storageHostedLogStaleAfter))
}
