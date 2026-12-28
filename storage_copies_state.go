//go:build !sidecar_http && !ios_extension

// Which device keeps a full copy of the network's storage, how far each is, and the copy that this one keeps (§11.13's
// durability rows; owner decision 1593). The copy itself is storage_copy_store.go's, asking another device about its own is
// storage_copy_peer.go's, and a copy in the lost holder's place is storage_take_over.go's.
//
//	who      a network-scope designation for mirror (IndexerSet), signed by an Owner's or Admin's device at a person's yes. Only
//	         an Owner's consented device keeps one, since the holder hands its store whole to no other, and never the holder
//	pass     the holder's newest snapshot into the copy, every passInterval, and sooner where the log went on since. A pass that
//	         takes long is run the more seldom. A holder that doesn't answer is tried again, and the copy stays as it is
//	check    everything read again once a week, and right after a disk that failed
//	ended    the designation retired: the copy goes, once the holder's own snapshot shows the copy's log and every repo the copy
//	         has. While the holder is away nothing is deleted
//	another  where the network's storage became another store, the copy of the new one is begun, and the old copy goes once the
//	         new one got to its end
//	kept     storage.copies beside storage.state: this device's copy, what the others last said of theirs, and a taking over
//
// No line logged here has a name, an id or a digest (I-13).

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"
	"weak"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	storageCopiesFileName     = "storage.copies"
	storageCopiesVersion      = 1
	storageCopiesMaxByteCount = 8 << 20
	// a copy that holds more repos than this says how many, and names none
	storageCopyNamedRepoMaxCount = 4096
)

// When a copy is brought up to date, checked and asked about.
type StorageCopiesSettings struct {
	// Between two passes, 15 minutes, and at most, 6 hours: PassFactor times what the last one took, 10.
	PassInterval    time.Duration
	PassIntervalMax time.Duration
	PassFactor      int
	// Between two passes where the network's log went on since: 5 minutes.
	PassIntervalMin time.Duration
	// The wait after a pass that failed, 1 minute, doubling to PassInterval, and after one without room, 1 hour.
	RetryInterval time.Duration
	RoomInterval  time.Duration
	// Between two checks of everything: 7 days.
	CheckInterval time.Duration
	// How often this device looks whether it keeps a copy: 1 minute. It reads what it holds, and asks nobody.
	LookInterval time.Duration
	// How often an open page asks the devices, those with a copy 10 seconds and the others 1 minute, and how long one has to
	// answer: 20 seconds.
	AskInterval      time.Duration
	AskOtherInterval time.Duration
	AskTimeout       time.Duration
	// The holder is lost to a person once it hasn't answered this long: 5 minutes.
	SilentTime time.Duration
	// An answer that a person may act on is at most this old: 10 minutes.
	HeardTime time.Duration
	// The devices bring what the copy lacks until each has said that it did, or this long: 30 days.
	BringTime time.Duration
	// What came short is said to be all there is once every device has brought its part, or after this long: 1 day.
	SignTime time.Duration
	// A taking over that runs is looked at this often: 5 seconds. A person who said yes waits this long for the copy's device:
	// 45 seconds, and a last question to the holder has this long: 10 seconds.
	TakeInterval   time.Duration
	TakeAnswerTime time.Duration
	HolderAskTime  time.Duration
	Copy           *StorageCopySettings
}

// The defaults.
func DefaultStorageCopiesSettings() *StorageCopiesSettings {
	return &StorageCopiesSettings{
		PassInterval: 15 * time.Minute, PassIntervalMax: 6 * time.Hour, PassFactor: 10, PassIntervalMin: 5 * time.Minute,
		RetryInterval: time.Minute, RoomInterval: time.Hour, CheckInterval: 7 * 24 * time.Hour, LookInterval: time.Minute,
		AskInterval: 10 * time.Second, AskOtherInterval: time.Minute, AskTimeout: 20 * time.Second, SilentTime: 5 * time.Minute,
		HeardTime: 10 * time.Minute, BringTime: 30 * 24 * time.Hour, SignTime: 24 * time.Hour,
		TakeInterval: 5 * time.Second, TakeAnswerTime: 45 * time.Second, HolderAskTime: 10 * time.Second, Copy: DefaultStorageCopySettings(),
	}
}

// The copy this device keeps.
type storageCopyOwn struct {
	// what names its directory, drawn before anything is written there: this device can have had a store of that log before
	Directory     []byte `json:"directory"`
	GenesisSha256 []byte `json:"genesis_sha256"`
	BegunMs       int64  `json:"begun_ms"`
	// the device whose storage the copy is of, by the last pass that ended
	HolderId *Id `json:"holder_id,omitempty"`
	// how long the last pass took
	PassMs int64 `json:"pass_ms,omitempty"`
	// the designation ended, and the copy is on its way out
	Leaving bool `json:"leaving,omitempty"`
}

// What another device last said of its copy.
type storageCopyHeard struct {
	AtMs   int64              `json:"at_ms"`
	Answer *storageCopyAnswer `json:"answer"`
}

// storage.copies.
type storageCopiesRecord struct {
	Version int             `json:"version"`
	Own     *storageCopyOwn `json:"own,omitempty"`
	// the directories of copies this device no longer keeps, deleted once the newer one got to its end, and of those that the
	// person gave up (storage_copy_delete.go)
	Left    [][]byte                     `json:"left,omitempty"`
	Deleted [][]byte                     `json:"deleted,omitempty"`
	Heard   map[string]*storageCopyHeard `json:"heard,omitempty"`
	// this device's copy takes the holder's place, this device's person had one take it, and this device's part afterwards
	// (storage_take_over.go)
	Take  *storageTake      `json:"take,omitempty"`
	Drive *storageTakeDrive `json:"drive,omitempty"`
	Part  *storageTakePart  `json:"part,omitempty"`
	// the enclaves that were said to be gone on this device (storage_take_left.go)
	GoneTagIds []Id `json:"gone_tag_ids,omitempty"`
}

// One Sidecar's copies.
type storageCopies struct {
	sidecar  weak.Pointer[Sidecar]
	wake     chan struct{}
	settings *StorageCopiesSettings
	// one act of the person's at a time, and one word of a device's, this one's among them, that the copy is to take over
	actLock  sync.Mutex
	takeLock sync.Mutex
	// held by what reads or changes the copy's directory: a pass, a taking over, or a bringing back out of it
	// (storage_copy_back.go), which can last. The keeper then looks again later
	directoryLock sync.Mutex

	stateLock sync.Mutex
	installed bool
	started   bool
	closed    bool
	networkId *Id
	record    *storageCopiesRecord
	// what this device says of its own copy, nil until the copy was read once
	own *storageCopyAnswer
	// what it has of the storage that it gave away, nil for none, as it was read last
	left       *storageCopyAnswer
	leftReadAt time.Time
	// ends the pass or the check that runs, nil for none
	stop context.CancelFunc
	// the storage goes on at a device whose log ends before what this one read of it, as the last look at it found, so that this
	// one doesn't go over (storage_take_part.go)
	further bool
	// the device that our servers refused by last, nil for none (storage_holder_other.go), and the loop that has them know the
	// holder after a removal
	otherHolder *storageOtherHolder
	holderRetry sidecarRetryLoop
	// how far this device's tries to bring its part of the taking over sentFor got, by repo and ref: not saved, since a store
	// that is asked again takes all of it again (storage_take_part.go)
	sentFor Id
	sent    map[Id]map[Id]uint64
	// when the next pass is due, and the wait after one that failed
	dueAt time.Time
	retry time.Duration
	// the devices designated at the state of that position
	designatedAt    uint64
	designatedChain [sha256.Size]byte
	designated      []Id
	designatedKnown bool
	// the page's questions
	asking       bool
	askedAt      time.Time
	askedOtherAt time.Time
	// a test's own questions and disk, nil in production
	ask        func(ctx context.Context, sidecarId Id, ask *storageCopyAsk) (*storageCopyAnswer, error)
	endSignIns func(ctx context.Context, signInIds []Id, succession *storageSuccession) error
	tellHolder func(ctx context.Context, tell *storageHolderTell) error
}

// This Sidecar's copies, made at first use.
func (self *Sidecar) storageCopies() *storageCopies {
	self.storageCopying.lock.Lock()
	defer self.storageCopying.lock.Unlock()
	copies, ok := self.storageCopying.value.(*storageCopies)
	if !ok {
		settings := DefaultStorageCopiesSettings()
		if storage := self.settings.Storage; storage != nil && storage.copies != nil {
			settings = storage.copies.(*StorageCopiesSettings)
		}
		copies = &storageCopies{sidecar: weak.Make(self), wake: make(chan struct{}, 1), settings: settings}
		self.storageCopying.value = copies
	}
	return copies
}

// As the storage component opens: the pages' two status fields, and the keeper.
func (self *Sidecar) installStorageCopies() {
	copies := self.storageCopies()
	copies.stateLock.Lock()
	first := !copies.installed
	copies.installed, copies.closed = true, false
	copies.stateLock.Unlock()
	if _, err := self.storageCopiesRecord(); err != nil {
		self.log.Warningf("[storage]the record of the full copies does not read: %s", err)
	}
	if first {
		self.RegisterStorageStatusSource("copies", self.fillStorageCopiesStatus)
	}
	copies.start(self)
}

// At Lock and at the Sidecar's close: a pass ends, and none begins.
func (self *Sidecar) lockStorageCopies() {
	copies := self.storageCopies()
	copies.stateLock.Lock()
	copies.closed = true
	stop := copies.stop
	copies.stateLock.Unlock()
	if stop != nil {
		stop()
	}
}

// Starts the keeper for the Sidecar's life, once. A Sidecar with no run context, a test's, runs passes itself.
func (self *storageCopies) start(sidecar *Sidecar) {
	self.signal()
	if sidecar.ctx == nil || sidecar.ctx.Err() != nil {
		return
	}
	self.stateLock.Lock()
	started := self.started
	self.started = true
	self.stateLock.Unlock()
	if !started {
		go self.run(sidecar.ctx, clockOrReal(sidecar.clock))
	}
}

// Wakes the copy's loop without waiting for it.
func (self *storageCopies) signal() {
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// A pass, then its wait or a wake, until the context ends or the Sidecar is gone.
func (self *storageCopies) run(ctx context.Context, clock Clock) {
	for {
		sidecar := self.sidecar.Value()
		if sidecar == nil || ctx.Err() != nil {
			return
		}
		release, err := sidecar.awaitWorkItem(ctx)
		if err != nil {
			return
		}
		wait := sidecar.storageCopiesPass(ctx)
		release()
		// the wait holds no reference that would keep the Sidecar alive
		sidecar = nil
		stop := clock.AfterFunc(wait, self.signal)
		select {
		case <-ctx.Done():
			stop()
			return
		case <-self.wake:
			stop()
		}
	}
}

// The record, from memory once read; an empty one before the first.
func (self *Sidecar) storageCopiesRecord() (*storageCopiesRecord, error) {
	store, networkId, err := self.storageStateStore()
	if err != nil {
		return nil, err
	}
	copies := self.storageCopies()
	copies.stateLock.Lock()
	defer copies.stateLock.Unlock()
	if copies.record != nil && copies.networkId != nil && *copies.networkId == networkId {
		return copies.record.clone(), nil
	}
	record := &storageCopiesRecord{Version: storageCopiesVersion}
	reader, err := store.Open(storageCopiesFileName)
	switch {
	case errors.Is(err, ErrSidecarStoreAbsent):
	case err != nil:
		return nil, fmt.Errorf("%w: storage.copies: %w", ErrSidecarStoreFailed, err)
	default:
		content, err := io.ReadAll(io.LimitReader(reader, storageCopiesMaxByteCount+1))
		if err = errors.Join(err, reader.Close()); err != nil {
			return nil, fmt.Errorf("%w: storage.copies: %w", ErrSidecarStoreFailed, err)
		}
		if storageCopiesMaxByteCount < len(content) || json.Unmarshal(content, record) != nil || !record.valid() {
			return nil, fmt.Errorf("%w: storage.copies does not decode", ErrSidecarStoreFailed)
		}
	}
	if copies.networkId == nil || *copies.networkId != networkId {
		copies.own, copies.designatedAt, copies.dueAt, copies.retry = nil, 0, time.Time{}, 0
	}
	copies.networkId, copies.record = &networkId, record
	return record.clone(), nil
}

// Whether the record is one: a directory is what names a copy's place on this disk, so one of another form is refused.
func (self *storageCopiesRecord) valid() bool {
	return self.Version == storageCopiesVersion &&
		(self.Own == nil || len(self.Own.Directory) == sha256.Size && len(self.Own.GenesisSha256) == sha256.Size) &&
		!slices.ContainsFunc(slices.Concat(self.Left, self.Deleted), func(directory []byte) bool { return len(directory) != sha256.Size }) &&
		(self.Take == nil || self.Take.valid()) && (self.Drive == nil || self.Drive.valid()) && (self.Part == nil || self.Part.valid())
}

// Changes the record, on disk before in memory. One that doesn't read is never written over, and one that change refuses
// stays as it is.
func (self *Sidecar) updateStorageCopiesRecord(change func(record *storageCopiesRecord) error) error {
	if _, err := self.storageCopiesRecord(); err != nil {
		return err
	}
	store, networkId, err := self.storageStateStore()
	if err != nil {
		return err
	}
	copies := self.storageCopies()
	copies.stateLock.Lock()
	defer copies.stateLock.Unlock()
	if copies.record == nil || copies.networkId == nil || *copies.networkId != networkId {
		return errStorageStateNoNetwork
	}
	record := copies.record.clone()
	if err := change(record); err != nil {
		return err
	}
	content, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if storageCopiesMaxByteCount < len(content) {
		return fmt.Errorf("%w: storage.copies is too long", ErrSidecarStoreFailed)
	}
	writer, err := store.Create(storageCopiesFileName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(content); err != nil {
		return err
	}
	if err := writer.Commit(); err != nil {
		return err
	}
	copies.record = record
	return nil
}

// A deep copy, its map never nil.
func (self *storageCopiesRecord) clone() *storageCopiesRecord {
	copied := *self
	if self.Own != nil {
		own := *self.Own
		own.Directory, own.GenesisSha256 = bytes.Clone(own.Directory), bytes.Clone(own.GenesisSha256)
		copied.Own = &own
	}
	copied.Left, copied.Deleted = nil, nil
	for _, directory := range self.Left {
		copied.Left = append(copied.Left, bytes.Clone(directory))
	}
	for _, directory := range self.Deleted {
		copied.Deleted = append(copied.Deleted, bytes.Clone(directory))
	}
	copied.Heard = map[string]*storageCopyHeard{}
	for key, heard := range self.Heard {
		// an answer is never changed once kept
		kept := *heard
		copied.Heard[key] = &kept
	}
	copied.Take, copied.Drive, copied.Part = self.Take.clone(), self.Drive.clone(), self.Part.clone()
	copied.GoneTagIds = slices.Clone(self.GoneTagIds)
	return &copied
}

// Whether this host can keep a full copy: a disk of its own and no store that lives in an app or an enclave.
func (self *Sidecar) keepsStorageCopies() bool {
	component := self.storageComponent()
	if component == nil || !component.holdsStores() || component.appHost || storagePagesLocal == nil {
		return false
	}
	_, confined := component.fs.(storageIndexerVolume)
	return !confined
}

// The network store in use, as another device holds it or this one does: its holder and its Genesis. False for every other
// storage, and while it isn't known which one is in use.
func (self *Sidecar) storageCopiesOf() (StorageStoreRef, bool) {
	inUse, initialized, provisional := self.storageJoinTracked()
	return inUse, initialized && !provisional && inUse.Mode == StorageModeNetwork && inUse.HolderId != nil && len(inUse.GenesisSha256) == sha256.Size
}

// The devices state designates for a full copy, but the holder, and whether every designation opened here. One whose
// services don't open is neither taken for a copy nor for none.
func (self *Sidecar) storageCopyDevices(state *ConfigState) ([]Id, bool) {
	copies := self.storageCopies()
	pin := state.Pin()
	copies.stateLock.Lock()
	if copies.designatedKnown && copies.designatedAt == pin.GetVersion() && bytes.Equal(copies.designatedChain[:], pin.GetChain()) {
		defer copies.stateLock.Unlock()
		return slices.Clone(copies.designated), true
	}
	copies.stateLock.Unlock()
	designated, known := []Id{}, true
	holder, held := state.StoreIndexer()
	for _, indexer := range state.Indexers() {
		if indexer.Scope != protocol.IndexerScope_INDEXER_SCOPE_NETWORK || held && holder.SidecarId == indexer.SidecarId {
			continue
		}
		services, err := self.indexerServices(state, indexer)
		if err != nil {
			known = false
			continue
		}
		if slices.Contains(services, protocol.IndexerService_INDEXER_SERVICE_MIRROR) && !slices.Contains(designated, indexer.SidecarId) {
			designated = append(designated, indexer.SidecarId)
		}
	}
	slices.SortFunc(designated, Id.Cmp)
	copies.stateLock.Lock()
	defer copies.stateLock.Unlock()
	copies.designated, copies.designatedKnown, copies.designatedAt = designated, known, pin.GetVersion()
	copy(copies.designatedChain[:], pin.GetChain())
	return slices.Clone(designated), known
}

// One look: a taking over first, then this device's own copy. Answers the wait before the next.
func (self *Sidecar) storageCopiesPass(ctx context.Context) time.Duration {
	copies := self.storageCopies()
	settings := copies.settings
	copies.stateLock.Lock()
	closed := copies.closed
	copies.stateLock.Unlock()
	record, err := self.storageCopiesRecord()
	if closed || err != nil || ctx.Err() != nil {
		return settings.LookInterval
	}
	if record.Take != nil || record.Drive != nil || record.Part != nil {
		if wait, busy := self.storageTakeOverPass(ctx); busy {
			return min(wait, settings.LookInterval)
		}
	}
	if storagePagesLocal == nil {
		return settings.LookInterval
	}
	return min(storagePagesLocal.keepCopy(self, ctx), settings.LookInterval)
}

// Brings this device's copy up to date where one is due, begins one or takes one away. Answers the wait before the next look.
func (self *Sidecar) keepStorageCopy(ctx context.Context) time.Duration {
	copies, identity := self.storageCopies(), self.currentIdentity()
	settings := copies.settings
	if identity == nil || !self.keepsStorageCopies() || !copies.directoryLock.TryLock() {
		return settings.LookInterval
	}
	defer copies.directoryLock.Unlock()
	inUse, network := self.storageCopiesOf()
	state, err := self.verifiedConfigState()
	record, recordErr := self.storageCopiesRecord()
	if recordErr == nil && len(record.Deleted) != 0 {
		if err := self.removeStorageCopiesDeleted(ctx); err != nil {
			return settings.LookInterval
		}
		if record.Own == nil {
			copies.setOwn(nil)
			copies.setDue(time.Time{}, 0)
		}
	}
	if !network && err == nil && recordErr == nil {
		// the network's storage is on our servers, or this device's is an island: a copy that all moved with goes
		return self.leaveMovedStorageCopy(ctx, state, record)
	}
	if !network || err != nil || recordErr != nil || !storageJoinStateOf(state, inUse) {
		// whether a copy is asked for is read from the log of the store in use alone
		return settings.LookInterval
	}
	holds := *inUse.HolderId == identity.SidecarId
	designated, known := self.storageCopyDevices(state)
	owner := state.OwnersConsentedDevice(identity.SidecarId, self.clock.Now())
	wanted := !holds && owner && slices.Contains(designated, identity.SidecarId)
	// a device that is no Owner's keeps none, whatever its designations open to
	known = known || !owner
	if record.Own != nil && record.Take == nil && (holds || !bytes.Equal(record.Own.GenesisSha256, inUse.GenesisSha256)) {
		// the network's storage is this device's own, or another one. That copy gets no pass any more: it goes once the storage in
		// use shows all that it holds, or by the person's yes (storage_copy_delete.go), and a new one begins after it
		wanted, known = false, true
	}
	switch {
	case record.Own == nil && !wanted:
		copies.setOwn(nil)
		if now := self.clock.Now(); len(record.Left) != 0 && known && !now.Before(copies.dueTime()) {
			copies.setDue(now.Add(settings.PassInterval), 0)
			if self.storageHolderHasCopies(ctx, record.Left) {
				self.removeStorageCopiesLeft(ctx)
			}
		}
		return settings.LookInterval
	case record.Own == nil:
		directory := make([]byte, sha256.Size)
		if _, err := cryptorand.Read(directory); err != nil {
			return settings.LookInterval
		}
		if err := self.updateStorageCopiesRecord(func(record *storageCopiesRecord) error {
			record.Own = &storageCopyOwn{Directory: directory, GenesisSha256: bytes.Clone(inUse.GenesisSha256), BegunMs: self.clock.Now().UnixMilli()}
			return nil
		}); err != nil {
			self.log.Warningf("[storage]a full copy could not be begun: %s", err)
			return settings.LookInterval
		}
		copies.setDue(time.Time{}, 0)
	case !wanted && !known:
		// a designation that doesn't open here may be this device's
		return settings.LookInterval
	case record.Own.Leaving != !wanted:
		if err := self.updateStorageCopiesRecord(func(record *storageCopiesRecord) error {
			if record.Own != nil {
				record.Own.Leaving = !wanted
			}
			return nil
		}); err != nil {
			return settings.LookInterval
		}
		copies.setDue(time.Time{}, 0)
	}
	now := self.clock.Now()
	copies.stateLock.Lock()
	dueAt, own := copies.dueAt, copies.own
	copies.stateLock.Unlock()
	if own != nil && wanted && 0 < own.PassedAtMs && own.TipVersion < state.Pin().GetVersion() {
		if sooner := time.UnixMilli(own.PassedAtMs).Add(settings.PassIntervalMin); sooner.Before(dueAt) && copies.failed() == 0 {
			dueAt = sooner
		}
	}
	if own != nil && now.Before(dueAt) {
		return dueAt.Sub(now)
	}
	return self.runStorageCopy(ctx, wanted)
}

// The answer kept for the others and this device's page. nil for no copy.
func (self *storageCopies) setOwn(own *storageCopyAnswer) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.own = own
}

// Records when the copy's next pass is due and how long a retry waits.
func (self *storageCopies) setDue(dueAt time.Time, retry time.Duration) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.dueAt, self.retry = dueAt, retry
}

// When the next pass is due.
func (self *storageCopies) dueTime() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.dueAt
}

// The wait after the last pass that failed, 0 for none.
func (self *storageCopies) failed() time.Duration {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.retry
}

// Opens the copy and does what is due: a pass, a check, or its end. One at a time, on the keeper's goroutine. A taking over,
// Lock and the Sidecar's close end it part way, and the next run goes on.
func (self *Sidecar) runStorageCopy(ctx context.Context, wanted bool) time.Duration {
	copies := self.storageCopies()
	settings := copies.settings
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	copies.stateLock.Lock()
	if copies.closed {
		copies.stateLock.Unlock()
		return settings.LookInterval
	}
	copies.stop = cancel
	copies.stateLock.Unlock()
	defer func() {
		copies.stateLock.Lock()
		copies.stop = nil
		copies.stateLock.Unlock()
	}()
	var err error
	if wanted {
		err = self.passStorageCopy(runCtx)
	} else {
		err = self.leaveStorageCopy(runCtx)
	}
	now := self.clock.Now()
	if err == nil {
		record, recordErr := self.storageCopiesRecord()
		wait := settings.PassInterval
		if recordErr == nil && record.Own != nil {
			wait = min(max(settings.PassInterval, time.Duration(settings.PassFactor)*time.Duration(record.Own.PassMs)*time.Millisecond), settings.PassIntervalMax)
		}
		copies.setDue(now.Add(wait), 0)
		self.StorageChanged()
		return wait
	}
	if runCtx.Err() == nil {
		self.log.Infof("[storage]the full copy waits: %s", err)
	}
	wait := min(max(settings.RetryInterval, 2*copies.failed()), settings.PassInterval)
	if errors.Is(err, ErrStorageCopyRoom) {
		wait = settings.RoomInterval
	}
	copies.setDue(now.Add(wait), wait)
	self.StorageChanged()
	return wait
}

// This device's copy, open. The caller closes it.
func (self *Sidecar) openOwnStorageCopy(ctx context.Context, own *storageCopyOwn) (*storageCopy, error) {
	component, identity := self.storageComponent(), self.currentIdentity()
	if component == nil || !component.holdsStores() || identity == nil {
		return nil, errStorageNoEngines
	}
	storageFs, err := component.storesFs()
	if err != nil {
		return nil, err
	}
	return openStorageCopy(ctx, storageFs, StorageStoreDirectoryName(identity.NetworkId, own.Directory), self.clock, self.storageCopies().settings.Copy)
}

// Brings the copy to the holder's newest snapshot, and reads all of it again where that is due.
func (self *Sidecar) passStorageCopy(ctx context.Context) (passErr error) {
	copies := self.storageCopies()
	record, err := self.storageCopiesRecord()
	if err != nil || record.Own == nil {
		return cmp.Or(err, ErrStorageCopyUnfinished)
	}
	copied, err := self.openOwnStorageCopy(ctx, record.Own)
	if err != nil {
		return err
	}
	defer func() { passErr = errors.Join(passErr, copied.Close()) }()
	answer, err := self.readOwnStorageCopy(ctx, copied)
	if err != nil {
		return err
	}
	copies.setOwn(answer)
	begun := self.clock.Now()
	inUse, _ := self.storageCopiesOf()
	snapshot, err := self.remoteExportSnapshot(ctx)
	if err != nil {
		// what stands is as good as it was
		return self.noteStorageCopy(answer, err)
	}
	stands := func(repoId Id) bool { return storageCopyRepoStands(snapshot.state, repoId) }
	if _, err := copied.pass(ctx, snapshot, stands, func(progress storageCopyProgress) {
		now := *answer
		now.DoneByteCount, now.ByteCount = progress.DoneByteCount, progress.ByteCount
		if now.CurrentAtMs == 0 {
			now.State = StorageCopyCopying
		}
		copies.setOwn(&now)
	}); err != nil {
		return self.noteStorageCopy(answer, err)
	}
	if err := self.updateStorageCopiesRecord(func(record *storageCopiesRecord) error {
		if record.Own != nil {
			record.Own.PassMs = self.clock.Now().Sub(begun).Milliseconds()
			if after, network := self.storageCopiesOf(); network && inUse.HolderId != nil && *inUse.HolderId == *after.HolderId {
				record.Own.HolderId = storageMigrateCloneId(after.HolderId)
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if answer, err = self.readOwnStorageCopy(ctx, copied); err != nil {
		return err
	}
	answer.PassedAtMs = self.clock.Now().UnixMilli()
	copies.setOwn(answer)
	if len(record.Left) != 0 && self.storageHolderHasCopies(ctx, record.Left) {
		self.removeStorageCopiesLeft(ctx)
	}
	checkedMs := max(answer.CheckedAtMs, record.Own.BegunMs)
	if time.Duration(self.clock.Now().UnixMilli()-checkedMs)*time.Millisecond < copies.settings.CheckInterval {
		return nil
	}
	if _, err := copied.check(ctx); err != nil {
		return err
	}
	checked, err := self.readOwnStorageCopy(ctx, copied)
	if err != nil {
		return err
	}
	checked.PassedAtMs = answer.PassedAtMs
	copies.setOwn(checked)
	return nil
}

// What a pass that failed leaves to say: what stands, and why it goes no further.
func (self *Sidecar) noteStorageCopy(answer *storageCopyAnswer, err error) error {
	now := *answer
	switch {
	case errors.Is(err, ErrStorageCopyAhead):
		now.State = StorageCopyAhead
	case errors.Is(err, ErrStorageCopyRoom):
		now.State = StorageCopyFull
	case now.CurrentAtMs != 0 && (now.State == StorageCopyCurrent || now.State == StorageCopyPartial):
		now.State = StorageCopyBehind
	}
	self.storageCopies().setOwn(&now)
	return err
}

// What the open copy is, as this device says it to the others and to its own page.
func (self *Sidecar) readOwnStorageCopy(ctx context.Context, copied *storageCopy) (*storageCopyAnswer, error) {
	answer := &storageCopyAnswer{State: StorageCopyCopying, Keeps: true}
	state, err := copied.state(ctx)
	if err != nil || state == nil {
		return answer, err
	}
	repoIds, err := copied.repoIds(ctx)
	if err != nil {
		return nil, err
	}
	answer.State = StorageCopyCurrent
	switch {
	case state.Ahead:
		// nothing is fetched for it, so nothing else is worth saying
		answer.State = StorageCopyAhead
	case len(state.Damaged) != 0:
		answer.State = StorageCopyDamaged
	case state.UnreadCount != 0:
		answer.State = StorageCopyPartial
	}
	answer.DoneByteCount, answer.ByteCount, answer.RepoCount = state.ByteCount, state.ByteCount, int64(len(repoIds))
	answer.CurrentAtMs, answer.CheckedAtMs = state.TakenMs, state.CheckedMs
	answer.HolderUnreadCount = state.UnreadCount
	keys := []string{}
	for _, unread := range state.Unread {
		keys = append(keys, unread.Key)
	}
	answer.HolderUnread = storageLeftOutOf(keys)
	answer.HolderUnread = answer.HolderUnread[:min(len(answer.HolderUnread), StorageCopyMissingNameMaxCount)]
	answer.TipVersion, answer.GenesisSha256, answer.ContentSha256 = state.Tip.Version, bytes.Clone(state.GenesisSha256), storageCopyContent(state)
	if answer.ReposNamed = len(repoIds) <= storageCopyNamedRepoMaxCount; answer.ReposNamed {
		slices.SortFunc(repoIds, Id.Cmp)
		for _, repoId := range repoIds {
			answer.RepoIds = append(answer.RepoIds, repoId[:]...)
		}
	}
	return answer, nil
}

// What a copy holds, in one digest: its list of objects and which of them didn't read.
func storageCopyContent(state *storageCopyState) []byte {
	hash := sha256.New()
	hash.Write(state.ListSha256)
	for _, key := range state.Damaged {
		hash.Write(binary.BigEndian.AppendUint32(nil, uint32(len(key))))
		hash.Write([]byte(key))
	}
	for _, unread := range state.Unread {
		if !unread.Kept {
			hash.Write(binary.BigEndian.AppendUint32(nil, uint32(len(unread.Key))))
			hash.Write([]byte(unread.Key))
		}
	}
	return hash.Sum(nil)
}

// Deletes the copy whose designation ended, once the holder's own snapshot shows that it is needed nowhere.
func (self *Sidecar) leaveStorageCopy(ctx context.Context) error {
	record, err := self.storageCopiesRecord()
	if err != nil || record.Own == nil {
		return err
	}
	copies := self.storageCopies()
	copies.stateLock.Lock()
	// what it said last stands until it is known again
	ahead := copies.own != nil && copies.own.State == StorageCopyAhead
	copies.stateLock.Unlock()
	if !ahead {
		copies.setOwn(&storageCopyAnswer{State: StorageCopyLeaving, Keeps: true})
	}
	copied, err := self.openOwnStorageCopy(ctx, record.Own)
	if err != nil {
		return err
	}
	has, err := self.storageHolderHasCopy(ctx, copied)
	if err != nil && ctx.Err() == nil && !self.isStorageCopyOwner() {
		// the holder shows its storage to an Owner's device alone, so nothing can ever prove here that it has all of this
		has, err = false, nil
	}
	answer, answerErr := self.readOwnStorageCopy(ctx, copied)
	if err = errors.Join(err, answerErr, copied.Close()); err != nil {
		return err
	}
	if !has {
		// it isn't being deleted, and nobody may think so
		answer.State = StorageCopyAhead
		copies.setOwn(answer)
		return errStorageCopyNeeded
	}
	if err := self.updateStorageCopiesRecord(func(record *storageCopiesRecord) error {
		if record.Own != nil && record.Own.Leaving && record.Take == nil {
			record.Left, record.Own = append(record.Left, record.Own.Directory), nil
		}
		return nil
	}); err != nil {
		return err
	}
	copies.setOwn(nil)
	return self.removeStorageCopiesLeft(ctx)
}

// The copy holds something that the holder's storage doesn't show, so it stays.
var errStorageCopyNeeded = errors.New("storage: the copy holds what the network's storage does not show")

// Whether the storage in use, asked now, has the log that copied ends at and everything of the network's that copied holds
// (storage_copy_ahead.go).
func (self *Sidecar) storageHolderHasCopy(ctx context.Context, copied *storageCopy) (bool, error) {
	state, err := copied.state(ctx)
	if err != nil {
		return false, err
	}
	if state == nil {
		// never finished, so there was nothing here that anybody could have used
		return true, nil
	}
	if inUse, network := self.storageCopiesOf(); network && !bytes.Equal(inUse.GenesisSha256, state.GenesisSha256) {
		// a copy of another storage. The network may have left that one with nothing brought along, once its holder was lost, and
		// nothing here says otherwise: only the person deletes it
		return false, nil
	}
	snapshot, err := self.storageCopiesSnapshot(ctx)
	if err != nil {
		return false, err
	}
	defer snapshot.Release()
	if !bytes.Equal(snapshot.GenesisSha256(), state.GenesisSha256) {
		return false, nil
	}
	if !snapshot.state.OnChain(state.pin()) {
		return false, nil
	}
	err = copied.ahead(ctx, snapshot, state, func(repoId Id) bool { return storageCopyRepoStands(snapshot.state, repoId) })
	if errors.Is(err, ErrStorageCopyAhead) {
		return false, nil
	}
	return err == nil, err
}

// The network's storage in use as it is now, at the device that holds it or on this one's own disk. The caller releases it.
func (self *Sidecar) storageCopiesSnapshot(ctx context.Context) (*StorageExportSnapshot, error) {
	inUse, network := self.storageCopiesOf()
	identity, component := self.currentIdentity(), self.storageComponent()
	if !network || identity == nil || *inUse.HolderId != identity.SidecarId {
		return self.remoteExportSnapshot(ctx)
	}
	if component != nil {
		if service, ok := component.held().(*StorageService); ok {
			return service.ExportSnapshot(ctx)
		}
	}
	return nil, ErrStorageStoreUnreachable
}

// storageHolderHasCopy of each directory in left, copies this device no longer keeps.
func (self *Sidecar) storageHolderHasCopies(ctx context.Context, left [][]byte) bool {
	kept, err := self.storageStateRecord()
	if err != nil {
		return false
	}
	for _, directory := range left {
		if slices.ContainsFunc(kept.StoresOwn, func(own storageStateOwnStore) bool { return bytes.Equal(own.Directory, directory) }) {
			// it is a store by now, which removeStorageCopiesLeft leaves
			continue
		}
		copied, err := self.openOwnStorageCopy(ctx, &storageCopyOwn{Directory: directory})
		if err != nil {
			return false
		}
		has, err := self.storageHolderHasCopy(ctx, copied)
		if closeErr := copied.Close(); err != nil || closeErr != nil || !has {
			return false
		}
	}
	return true
}

// Deletes the copies this device no longer keeps. A kill part way leaves the rest to the next call.
func (self *Sidecar) removeStorageCopiesLeft(ctx context.Context) error {
	return self.removeStorageCopyDirectories(ctx, func(record *storageCopiesRecord) *[][]byte { return &record.Left })
}

// The status's two fields for the storage page's row, and which repositories this device couldn't bring there whole.
func (self *Sidecar) fillStorageCopiesStatus(status *SidecarStorageState) {
	if _, network := self.storageCopiesOf(); !network {
		if self.movedStorageCopy() != nil {
			status.CopiesOffered, status.Copies, status.CopyStays = true, 1, true
		}
		return
	}
	status.CopiesOffered, status.CopyStays = true, self.keepsStorageCopyAhead()
	if record, err := self.storageCopiesRecord(); err == nil && record.Part != nil && len(record.Part.Left) != 0 {
		status.tellNotBrought(self.storageRepoNames(record.Part.leftRepoIds()))
	}
	if state, err := self.verifiedConfigState(); err == nil {
		designated, _ := self.storageCopyDevices(state)
		status.Copies = len(designated)
	}
}

// The network's storage and its full copies, now, from what this device knows. An open page has the devices asked behind it,
// and hears the status change once they answered.
func (self *Sidecar) StorageCopies(ctx context.Context) (*StorageCopies, error) {
	identity := self.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	page := &StorageCopies{Copies: []*StorageCopy{}}
	if other := self.storageOtherHolderKept(); other != nil {
		holderId := other.HolderId
		page.OtherHolderId, page.OtherHolderName, page.OtherHolderSinceMs = &holderId, other.Name, other.SinceMs
	}
	inUse, network := self.storageCopiesOf()
	if !network {
		self.fillMovedStorageCopy(page, identity.SidecarId)
		return page, nil
	}
	record, err := self.storageCopiesRecord()
	if err != nil {
		return nil, err
	}
	holderId, now := *inUse.HolderId, self.clock.Now()
	page.Offered, page.HolderId, page.HolderKind = true, &holderId, StorageHolderDevice
	page.HolderName, page.HolderThis = self.storageHolderName(holderId), holderId == identity.SidecarId
	if _, silentFor := self.silentNetworkStore(); silentFor != nil {
		page.AwaySinceMs = now.Add(-*silentFor).UnixMilli()
	}
	record.fillTakeOver(page, now, identity.SidecarId)
	if page.TakeOver == StorageTakeOverWaits {
		page.TakeOverOldName = self.storageHolderConfigName(record.Drive.Ask.HolderId)
	}
	state, err := self.verifiedConfigState()
	if err != nil || !storageJoinStateOf(state, inUse) {
		// the network's devices are not known until its log was read
		return page, nil
	}
	holder := state.SidecarRow(holderId)
	page.HolderRemoved = holder == nil || holder.GetRevokedAt() != 0
	page.HolderLocked = page.AwaySinceMs != 0 && !self.storageHolderGivenUp(ctx, record, state, holderId)
	if page.TakeOver == StorageTakeOverWaits {
		page.OldSignOut = self.takenOverSignOut(ctx, state, record.Drive.Ask.HolderId)
	}
	if _, enclave := ConfigRowEnclaveAdmission(holder); enclave {
		page.HolderKind = StorageHolderEnclave
	}
	designated, _ := self.storageCopyDevices(state)
	owner := state.OwnersConsentedDevice(identity.SidecarId, now)
	names := map[Id]string{}
	if authority, ok := self.authority().(SidecarClientNameAuthority); ok {
		names = authority.ClientNames()
	}
	askedSoon := slices.Clone(designated)
	for _, sidecarId := range state.SidecarIds() {
		isDesignated := slices.Contains(designated, sidecarId)
		answer, heardAtMs := self.storageCopyAnswerOf(record, identity.SidecarId, sidecarId)
		// this device's copy that has what the storage doesn't has its row, whoever's the device is by now, and if it holds the
		// storage itself: nothing else would say that it is there
		stays := sidecarId == identity.SidecarId && answer != nil && answer.State == StorageCopyAhead
		if !stays && (sidecarId == holderId || !isDesignated && !state.OwnersConsentedDevice(sidecarId, now)) {
			continue
		}
		row := &StorageCopy{SidecarId: sidecarId, Name: names[sidecarId], ThisDevice: sidecarId == identity.SidecarId, Kind: StorageHolderDevice, HeardAtMs: heardAtMs}
		if row.ThisDevice {
			row.HeardAtMs = now.UnixMilli()
		}
		// the storage from before a move takes the holder's place by the same yes as a copy, and nobody named it
		takes := isDesignated || answer.left()
		if takes && !isDesignated {
			askedSoon = append(askedSoon, sidecarId)
		}
		self.fillStorageCopyRow(row, answer, state, takes)
		row.CanAdd = owner && sidecarId != holderId && !takes && answer != nil && answer.Keeps && !answer.leaves()
		row.CanRemove = owner && isDesignated
		row.CanDelete = row.ThisDevice && row.State == StorageCopyAhead && self.mayDeleteStorageCopy(record, sidecarId)
		row.CanTakeOver = owner && takes && row.MissingKnown && self.storageHolderLost(page) &&
			now.Sub(time.UnixMilli(row.HeardAtMs)) <= self.storageCopies().settings.HeardTime && page.TakeOver == StorageTakeOverNone
		page.Copies = append(page.Copies, row)
	}
	slices.SortFunc(page.Copies, func(a *StorageCopy, b *StorageCopy) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), a.SidecarId.Cmp(b.SidecarId))
	})
	if owner {
		self.askStorageCopies(state, askedSoon)
	}
	if slices.ContainsFunc(page.Copies, func(row *StorageCopy) bool { return row.CanTakeOver }) {
		page.OldSignOut = self.takenOverSignOut(ctx, state, holderId)
	}
	return page, nil
}

// Whether the holder is one that a person may give up: removed from the network, or silent for a while.
func (self *Sidecar) storageHolderLost(page *StorageCopies) bool {
	return !page.HolderThis && !page.HolderLocked && (page.HolderRemoved ||
		page.AwaySinceMs != 0 && self.storageCopies().settings.SilentTime <= self.clock.Now().Sub(time.UnixMilli(page.AwaySinceMs)))
}

// What sidecarId last said of its copy, and when; this device's own is what it is now. nil for never.
func (self *Sidecar) storageCopyAnswerOf(record *storageCopiesRecord, thisId Id, sidecarId Id) (*storageCopyAnswer, int64) {
	if sidecarId == thisId {
		return self.ownStorageCopyAnswer(record), self.clock.Now().UnixMilli()
	}
	if heard := record.Heard[sidecarId.String()]; heard != nil && heard.Answer != nil {
		return heard.Answer, heard.AtMs
	}
	return nil, 0
}

// Fills row from answer: how far the copy is, and what of the network's repositories it lacks.
func (self *Sidecar) fillStorageCopyRow(row *StorageCopy, answer *storageCopyAnswer, state *ConfigState, designated bool) {
	if answer != nil {
		row.State = answer.State
	}
	if !designated {
		switch row.State {
		case StorageCopyNone:
		case StorageCopyAhead:
			row.CurrentAtMs, row.CheckedAtMs = answer.CurrentAtMs, answer.CheckedAtMs
		default:
			row.State = StorageCopyLeaving
		}
		return
	}
	if row.State == StorageCopyNone || answer.leaves() {
		// named, and its device hasn't read so far
		row.State = StorageCopyAsked
		return
	}
	row.DoneByteCount, row.ByteCount, row.RepoCount = answer.DoneByteCount, answer.ByteCount, answer.RepoCount
	row.CurrentAtMs, row.CheckedAtMs = answer.CurrentAtMs, answer.CheckedAtMs
	row.HolderUnreadCount, row.HolderUnread = answer.HolderUnreadCount, nil
	for _, each := range answer.HolderUnread {
		unread := *each
		row.HolderUnread = append(row.HolderUnread, &unread)
	}
	self.nameStorageLeftOut(row.HolderUnread)
	missing, known := storageCopyMissing(state, answer)
	if row.MissingKnown = known; !known {
		return
	}
	row.MissingCount, row.MissingMark = int64(len(missing)), storageCopyMissingMark(answer, missing)
	names, _ := self.RepoNames()
	for _, repoId := range missing {
		if name := names[repoId]; name != "" {
			row.MissingNames = append(row.MissingNames, name)
		}
	}
	slices.Sort(row.MissingNames)
	row.MissingNames = row.MissingNames[:min(len(row.MissingNames), StorageCopyMissingNameMaxCount)]
}

// The network's repositories in state that the copy of answer doesn't hold whole, sorted; false where nobody can say it: the
// copy never got to its end, is of another log, or names none of its repos. A repository deleted for good is none, and the
// listeners' is every device's own to write again.
func storageCopyMissing(state *ConfigState, answer *storageCopyAnswer) ([]Id, bool) {
	if answer == nil || answer.CurrentAtMs == 0 || !answer.ReposNamed || len(answer.RepoIds)%len(Id{}) != 0 ||
		!bytes.Equal(answer.GenesisSha256, state.genesisChain[:]) {
		return nil, false
	}
	held := map[Id]bool{}
	for chunk := range slices.Chunk(answer.RepoIds, len(Id{})) {
		held[Id(chunk)] = true
	}
	missing := []Id{}
	for _, repo := range evsMirrorProjectedRepos(state) {
		repoId, err := IdFromBytes(repo.GetRepoId())
		if err != nil {
			return nil, false
		}
		if deletion := repo.GetDeletion(); deletion != nil && deletion.GetNow() && deletion.GetRestoredAt() == 0 ||
			repo.GetKind() == protocol.RepoKind_REPO_KIND_LISTENERS || held[repoId] {
			continue
		}
		missing = append(missing, repoId)
	}
	slices.SortFunc(missing, Id.Cmp)
	return missing, true
}

// Names what a person was shown of a copy: what it holds, as of when, and each repository it lacks. A storage from before a
// move, all of it open, is as of now.
func storageCopyMissingMark(answer *storageCopyAnswer, missing []Id) string {
	hash := sha256.New()
	hash.Write(answer.ContentSha256)
	if !answer.left() {
		hash.Write(binary.BigEndian.AppendUint64(nil, uint64(answer.CurrentAtMs)))
	}
	for _, repoId := range missing {
		hash.Write(repoId[:])
	}
	return fmt.Sprintf("%x", hash.Sum(nil))
}

// The refusals of the page's acts. None names a device.
var (
	errStorageCopiesOwner   = &StorageRefusalError{Code: StorageRefusalNotDriver, Message: "only an Owner's own device sets who keeps a full copy"}
	errStorageCopiesOffered = &StorageRefusalError{Code: StorageRefusalRefused, Message: "the network doesn't keep its own storage, so there is nothing to copy"}
	errStorageCopyDevice    = &StorageRefusalError{Code: StorageRefusalRefused, Message: "that device can't keep a full copy"}
	errStorageCopyNone      = &StorageRefusalError{Code: StorageRefusalRefused, Message: "that device keeps no full copy"}
	errStorageCopyServices  = &StorageRefusalError{Code: StorageRefusalRefused, Message: "what that device does for the network doesn't read here: open the page again"}
)

// One act of the person's on that page.
func (self *Sidecar) ActOnStorageCopies(ctx context.Context, act *StorageCopiesAct, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	if err := storageMigrateConfirmed(origin); err != nil {
		return err
	}
	if act == nil || act.SidecarId == nil {
		return ErrStorageChoice
	}
	copies, identity := self.storageCopies(), self.currentIdentity()
	if identity == nil {
		return ErrSidecarNoIdentity
	}
	copies.actLock.Lock()
	defer copies.actLock.Unlock()
	if act.Act == StorageCopiesActDelete {
		// also of a storage that isn't in use any more
		return self.deleteStorageCopyAhead(*act.SidecarId)
	}
	if act.Act == StorageCopiesActHolderLost {
		// also for a restored storage, and for one in an enclave
		return self.endStorageOtherHolder(ctx, *act.SidecarId, check)
	}
	inUse, network := self.storageCopiesOf()
	if !network {
		return errStorageCopiesOffered
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return err
	}
	if !storageJoinStateOf(state, inUse) || !state.OwnersConsentedDevice(identity.SidecarId, self.clock.Now()) {
		return errStorageCopiesOwner
	}
	switch act.Act {
	case StorageCopiesActAdd:
		err = self.nameStorageCopy(ctx, state, inUse, *act.SidecarId, origin, check)
	case StorageCopiesActRemove:
		err = self.retireStorageCopy(ctx, state, *act.SidecarId, origin, check)
	case StorageCopiesActTakeOver:
		err = self.takeOverStorage(ctx, state, inUse, *act.SidecarId, act.MissingMark, check)
	default:
		return ErrStorageChoice
	}
	if errors.Is(err, ErrSidecarActPending) {
		// signed, and it goes to the log by itself
		err = nil
	}
	copies.stateLock.Lock()
	copies.askedAt, copies.askedOtherAt = time.Time{}, time.Time{}
	copies.stateLock.Unlock()
	copies.signal()
	self.StorageChanged()
	return err
}

// Designates sidecarId for a full copy, beside what it does for the network already.
func (self *Sidecar) nameStorageCopy(ctx context.Context, state *ConfigState, inUse StorageStoreRef, sidecarId Id, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	identity := self.currentIdentity()
	record, err := self.storageCopiesRecord()
	if err != nil {
		return err
	}
	answer, _ := self.storageCopyAnswerOf(record, identity.SidecarId, sidecarId)
	if sidecarId == *inUse.HolderId || !state.OwnersConsentedDevice(sidecarId, self.clock.Now()) || answer == nil || !answer.Keeps {
		return errStorageCopyDevice
	}
	services, err := self.indexerStandingServices(state, sidecarId, protocol.IndexerScope_INDEXER_SCOPE_NETWORK)
	if err != nil {
		// signed over, they would end
		return errStorageCopyServices
	}
	if slices.Contains(services, protocol.IndexerService_INDEXER_SERVICE_MIRROR) {
		return nil
	}
	return self.signStorageCopy(ctx, sidecarId, append(slices.Clone(services), protocol.IndexerService_INDEXER_SERVICE_MIRROR), origin, check)
}

// Ends sidecarId's designation for a full copy, and leaves it whatever else it does for the network.
func (self *Sidecar) retireStorageCopy(ctx context.Context, state *ConfigState, sidecarId Id, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	services, err := self.indexerStandingServices(state, sidecarId, protocol.IndexerScope_INDEXER_SCOPE_NETWORK)
	if err != nil {
		return errStorageCopyServices
	}
	if !slices.Contains(services, protocol.IndexerService_INDEXER_SERVICE_MIRROR) {
		return errStorageCopyNone
	}
	record, err := self.storageCopiesRecord()
	if err != nil {
		return err
	}
	if record.Drive != nil && record.Drive.NextMs == 0 && record.Drive.CopyId == sidecarId || record.Take != nil {
		return errStorageTakeOverRuns
	}
	left := slices.DeleteFunc(slices.Clone(services), func(service protocol.IndexerService) bool {
		return service == protocol.IndexerService_INDEXER_SERVICE_MIRROR
	})
	if len(left) != 0 {
		return self.signStorageCopy(ctx, sidecarId, left, origin, check)
	}
	act, err := self.newAct(origin)
	if err != nil {
		return err
	}
	if err := act.Add(bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
		SidecarId: sidecarId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Retire: true,
	}); err != nil {
		return err
	}
	_, err = act.Run(ctx, check)
	return err
}

// Names a device in the log as an indexer of the whole network, with the given services, which is how it comes to keep a full
// copy.
func (self *Sidecar) signStorageCopy(ctx context.Context, sidecarId Id, services []protocol.IndexerService, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	designation := &IndexerDesignation{SidecarId: sidecarId, Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Services: services}
	if follower := self.ConfigFollower(); follower != nil {
		designation.ConfigKey = follower.CurrentConfigKey
	}
	return self.DesignateIndexerSidecar(ctx, designation, origin, check)
}
