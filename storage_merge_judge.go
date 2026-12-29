//go:build !sidecar_http && !ios_extension

// Who may write into the store at home while it is merged into the hosted store: storage_merge_home.go's judgement,
// made for the store this device holds and kept up.
//
//	opening  before anybody reaches the store, by the mark alone
//	first    at the first contact with api, then at each limits answer, each step of the merge and each entry of the log
//	         that this device follows, and by itself: once a minute while the store waits for its entry or the hosted log
//	         did not answer, once an hour otherwise
//	order    a store that closes is closed before the mark is written, one that opens after. A mark that can't be written
//	         opens nothing
//	log      a store that was given over has its own log stopped too, which a disk from a backup may not have. That's
//	         only on the word of a log that this device trusts: another one's closes the store to writes and does no
//	         more, and what it said is undone once it's gone. A store that takes writes again takes its log back, where
//	         the merge had stopped it. One whose log can't be stopped can still be read
//
// The change-over holds the judgement off while it closes the store itself (changeOver).

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	// How often the hosted log is asked while the store waits for its entry, and while nothing is under way.
	storageMergeWaitInterval  = time.Minute
	storageMergeQuietInterval = time.Hour
	// The first wait after a question that failed, doubled each time up to storageMergeWaitInterval.
	storageMergeRetryInterval = 5 * time.Second
)

// What the component keeps of its store's merge.
type storageMergeWatch struct {
	log storageMergeLog
	// a test's log in place of api's, and its signature of a merge entry's body in place of this device's
	source ConfigProjectionReader
	sign   func(body []byte) ([]byte, error)
	// held for each judgement, and by the change-over from its closing to its end
	judgeLock sync.Mutex

	// the hosted store has the network's log, and nothing brings this device's own store into it yet
	// (storageTeamMover.tellApart)
	apart atomic.Bool

	stateLock sync.Mutex
	home      storageMergeHome
	// closed and replaced at each wake
	wake chan struct{}
}

// Has the judgement made again now.
func (self *storageMergeWatch) wakeUp() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.wake != nil {
		close(self.wake)
		self.wake = nil
	}
}

// Closed at the next wake.
func (self *storageMergeWatch) woken() <-chan struct{} {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.wake == nil {
		self.wake = make(chan struct{})
	}
	return self.wake
}

// What the store at home is by the newest judgement.
func (self *storageMergeWatch) atHome() storageMergeHome {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.home
}

// Keeps where the storage is, and says whether that is new.
func (self *storageMergeWatch) set(home storageMergeHome) (changed bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	changed = self.home != home
	self.home = home
	return changed
}

// SHA-256 of the store's own Signed Genesis, by its log on this disk, and that log's state; false for a store with no
// log yet.
func storageOwnGenesis(ctx context.Context, service StorageHeld) ([sha256.Size]byte, *ConfigState, bool, error) {
	state, err := service.LogState(ctx)
	if err != nil || state == nil {
		return [sha256.Size]byte{}, nil, false, err
	}
	return state.genesisChain, state, true, nil
}

// Stops the store's own log at its tip for the merge migrationId, durably. Nobody appends to it afterwards, and whoever
// tries is told that the hosted store has the network's log. The same stop again answers nil.
func (self *StorageService) StopLogForMerge(ctx context.Context, migrationId Id, tip *bridge.AuthPin) error {
	if migrationId == (Id{}) {
		return configLogBadRequest(errors.New("a stop for a merge names its move"))
	}
	if err := self.sequencer.HandOff(ctx, self.networkId, Id{}, tip, func(*ConfigState) error { return nil },
		func(context.Context) (Id, error) { return migrationId, nil }); err != nil {
		return err
	}
	// nothing follows it anywhere: what the store judges by stays the newest there is of its log
	self.hostedLogHeard()
	self.logAtHosted.Store(true)
	return nil
}

// Opens a store at home as its mark says, before anybody reaches it. Where that can't be put into force, the store can be
// read and takes no writes, and the next judgement tries again.
func (self *storageComponent) openMergedHome(ctx context.Context, service StorageHeld) error {
	self.merge.set(storageMergeHomeInUse)
	record, err := self.sidecar.storageStateRecord()
	if err != nil {
		return err
	}
	mark := record.StoreMerge
	if mark == nil {
		return nil
	}
	genesisSha256, _, begun, err := storageOwnGenesis(ctx, service)
	if err == nil && (!begun || !mark.of(genesisSha256)) {
		return nil
	}
	if err := self.applyMergedHome(ctx, service, mark.home(), mark); err != nil {
		self.sidecar.log.Warningf("[storage]this store takes no writes until its log says what became of its merge: %s", err)
	}
	return nil
}

// Puts a judgement into force on the held store, the mark that says it being on the disk; a nil mark leaves the store's
// log as it is.
func (self *storageComponent) applyMergedHome(ctx context.Context, service StorageHeld, home storageMergeHome, mark *storageMergeMark) error {
	changed := false
	if home != storageMergeHomeInUse {
		service.JudgeWrites(true, false)
		changed = self.merge.set(home)
	}
	if mark != nil {
		stopped, err := self.settleMergedLog(ctx, service, home, mark)
		if err != nil {
			// a log that can't go on, or can't be stopped, lets no write in
			service.JudgeWrites(true, false)
			if changed {
				self.sidecar.StorageChanged()
			}
			return err
		}
		if home != storageMergeHomeInUse {
			service.JudgeWrites(true, stopped && home != storageMergeHomeWaits)
		}
	}
	if home == storageMergeHomeInUse {
		service.JudgeWrites(false, false)
		changed = self.merge.set(home)
	}
	if changed {
		self.sidecar.StorageChanged()
	}
	return nil
}

// Stops the held store's log where the store was given over, and lets it go on where the store is in use after the merge
// had stopped it. The answer is whether it is stopped.
func (self *storageComponent) settleMergedLog(ctx context.Context, service StorageHeld, home storageMergeHome, mark *storageMergeMark) (bool, error) {
	moveId, stopped, err := service.HostedLogMove(ctx)
	if err != nil {
		return stopped, err
	}
	switch home {
	case storageMergeHomeInUse:
		if stopped && moveId == mark.MigrationId {
			return false, service.TakeBackLog(ctx, moveId)
		}
	case storageMergeHomeGiven, storageMergeHomeSetAside:
		if stopped || !mark.Trusted {
			return stopped, nil
		}
		_, state, begun, err := storageOwnGenesis(ctx, service)
		if err != nil || !begun {
			return false, err
		}
		if err := service.StopLogForMerge(ctx, mark.MigrationId, state.Pin()); err != nil {
			return false, err
		}
		return true, nil
	}
	return stopped, nil
}

// Whether the held store's log stopped for this merge, so that it goes on nowhere.
func (self *storageComponent) mergeStoppedLog(ctx context.Context, service StorageHeld) bool {
	record, err := self.sidecar.storageStateRecord()
	if err != nil || record.StoreMerge == nil {
		return false
	}
	moveId, stopped, err := service.HostedLogMove(ctx)
	return err == nil && stopped && moveId == record.StoreMerge.MigrationId
}

// Whether there is anything to ask the hosted store's log: this store has a mark, or the plan made the hosted store
// current while this device still holds its own.
func (self *storageComponent) mergeMayStand(mark *storageMergeMark) bool {
	return mark != nil || self.sidecar.StorageMode() == StorageModeHosted
}

// Judges the held store by the hosted store's log as it is now, and puts that into force. The answer is what the store is,
// with why the log gave no answer: the mark's own word stands then. While the change-over runs it judges nothing.
func (self *storageComponent) judgeMerge(ctx context.Context, service StorageHeld, network bool) (storageMergeHome, error) {
	if !self.merge.judgeLock.TryLock() {
		return self.merge.atHome(), nil
	}
	defer self.merge.judgeLock.Unlock()
	return self.judgeMergeWithLock(ctx, service, network)
}

// judgeMerge for whoever holds the judgement: the change-over, between its steps.
func (self *storageComponent) judgeMergeWithLock(ctx context.Context, service StorageHeld, network bool) (storageMergeHome, error) {
	record, err := self.sidecar.storageStateRecord()
	if err != nil {
		return self.merge.atHome(), err
	}
	mark, networkId := record.StoreMerge, service.NetworkId()
	if !self.mergeMayStand(mark) {
		return storageMergeHomeInUse, nil
	}
	genesisSha256, own, begun, err := storageOwnGenesis(ctx, service)
	if err != nil {
		return self.merge.atHome(), err
	}
	if !begun {
		return storageMergeHomeInUse, nil
	}
	identity := self.sidecar.currentIdentity()
	if identity == nil {
		return self.merge.atHome(), ErrSidecarNoIdentity
	}
	if !mark.of(genesisSha256) {
		mark = nil
	}
	seen := mark.seen()
	if mark != nil && !mark.Trusted {
		// a log that nobody here trusts is no floor for the one that is there now
		seen = nil
	}
	state, asked := self.readMergeLog(ctx, seen)
	if errors.Is(asked, errStorageMergeNoLog) && mark == nil {
		asked = nil
	}
	home, next := judgeStorageMergeHome(mark, identity.SidecarId, identity.IdentityPublicKey, genesisSha256, state)
	if next != nil && !next.Trusted && next.FiledBy == nil && state != nil && bytes.Equal(next.HostedGenesisSha256, state.genesisChain[:]) &&
		(self.merge.log.trusted(own, identity.SidecarId, self.sidecar.clock.Now()) || self.sidecar.followsHostedLog(state)) {
		// a disk from a backup, or a log that its designation makes known only now
		next = next.clone()
		next.Trusted = true
	}
	if next == nil && mark != nil {
		// what a log that nobody here trusts had said is undone. It never stopped this store's log, and the move that it
		// named may be another one, which did
		if err := self.sidecar.updateStorageStateRecordFor(&networkId, func(record *StorageStateRecord) { record.StoreMerge = nil }); err != nil {
			return self.merge.atHome(), err
		}
	}
	if next != nil && next != mark {
		if mark == nil || !bytes.Equal(mark.HostedGenesisSha256, next.HostedGenesisSha256) {
			next.Network = network
		}
		if home != storageMergeHomeInUse {
			service.JudgeWrites(true, false)
		}
		if err := self.sidecar.updateStorageStateRecordFor(&networkId, func(record *StorageStateRecord) { record.StoreMerge = next.clone() }); err != nil {
			return self.merge.atHome(), err
		}
	}
	if err := self.applyMergedHome(ctx, service, home, next); err != nil {
		return home, err
	}
	return home, asked
}

// The hosted store's log at its tip, read beside this device's own; nil with why it gave no answer.
func (self *storageComponent) readMergeLog(ctx context.Context, seen *bridge.AuthPin) (*ConfigState, error) {
	self.stateLock.Lock()
	api, networkId := self.api, self.networkId
	self.stateLock.Unlock()
	source := self.merge.source
	if source == nil && api != nil {
		source = api
	}
	if source == nil || networkId == nil {
		return nil, ErrConfigHostedNotConnected
	}
	_, device := self.sidecar.storageJoinSettings()
	return self.merge.log.read(ctx, self.sidecar.storageJoinLogSettings(), *networkId, device.JoinReadPageCount, source, seen)
}

// Keeps the judgement of the held store up for as long as ctx lasts (the file header's first row).
func (self *storageComponent) followMerge(ctx context.Context, service StorageHeld, network bool) {
	retry := storageMergeRetryInterval
	for {
		woken := self.merge.woken()
		home, err := self.judgeMerge(ctx, service, network)
		if ctx.Err() != nil {
			return
		}
		next := storageMergeQuietInterval
		switch {
		case err != nil:
			if !errors.Is(err, ErrConfigHostedNotConnected) {
				self.sidecar.log.Infof("[storage]the hosted log did not say what became of this store's merge: %s", err)
			}
			next, retry = retry, min(2*retry, storageMergeWaitInterval)
		case home == storageMergeHomeWaits:
			next, retry = storageMergeWaitInterval, storageMergeRetryInterval
		default:
			retry = storageMergeRetryInterval
		}
		select {
		case <-ctx.Done():
			return
		case <-woken:
		case <-self.sidecar.clock.After(next):
		}
	}
}
