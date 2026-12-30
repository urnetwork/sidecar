//go:build !sidecar_http && !ios_extension

// Community's network store, found and joined (STORAGE-814 T44; D-TEAM-35, D-TEAM-37; §7.9's discover and join rows,
// §11.13.1's join row, §5.6's safety row, FS-129). An Owner designates the store indexer (DesignateIndexerSidecar,
// config_indexer.go); every other device finds its holder by the listeners list and joins the store by an ordinary
// admission there, never on a listing's or its island's word:
//
//	holder    who holds the network store, StorageMode's source on Community (setStorageHolderSource), read with no
//	          I/O: the holder itself while the network store in use is its own, until a move's handoff ends its
//	          holding (storage-moves); for another device's network store in use, the store indexer that store's log
//	          designates once this device's verified state is that log, and otherwise its holder, a retire or a
//	          revocation ending the designation and never the holding; whom the hosted store's log designates, while a
//	          plan that ended leaves that store in use until its move home; this device, where the verified log of its own
//	          island designates it, the island becoming the network store in place (an Owner's `ur indexer add
//	          --store` on the daemon itself); and the holder a verified join named, which storage.join keeps beside
//	          storage.state, so a restart uses that store again with no second comparison. An island whose own log
//	          designates another device becomes the network store in place too, held by this device until that one takes
//	          it over (storage_give_island.go). Pro and Team never read it (storageModeAndHolder)
//	list      a Community device holding its island lists evs/store (storageJoinDiscover) at each start, as its
//	          verified state is installed, at each foreground (RefreshStoreJoin), and every
//	          Storage.Device.ListenersListInterval while it runs. An entry marked island is never taken for the store,
//	          and with no entry marked network live, or none whose log verified, the join shows the store indexer
//	          offline. An entry listed as serving whose holder did not answer, as one whose listener comes up again, is
//	          listed and read again from Storage.Device.ListenRetryInterval on, doubling to Storage.HolderRetryInterval,
//	          the rhythm at which that holder tries to listen; and so is a store that the person confirmed here and that
//	          has yet to admit this device, since the person waits for it. A store handed over, and one that a pairing
//	          or a key vouches for and that has yet to admit this device, take those waits once and then
//	          Storage.HolderRetryInterval's, doubling to Storage.HolderRetryMaxInterval
//	read      each live entry marked network is dialed under its own store_genesis (DialStoreHolder) and its log read
//	          on the pre-admission route, GET /network/config/projection, at most Storage.Device.JoinReadPageCount
//	          pages in Storage.Device.JoinReadTimeout: the Signed Genesis must hash to the entry's store_genesis and
//	          name this network, the log must verify as a keyless reader verifies it (NewConfigLogRowsOnly,
//	          RestoreConfigLogRowsOnly), and its verified state must designate the listed holder the store indexer,
//	          the first designated of several (StoreIndexer), or designate this very device, which takes the store over
//	          from the Owner's device that lists it (storageGivesStoreTo). Anything else refuses the entry, shown as the
//	          refusal; a holder answering 409 local_store_moved names the holder that took the store, which the join takes only
//	          once a later list names it
//	compare   a candidate that verified waits for the person: SafetyNumber over its Genesis and this device's
//	          identity key, which the person compares with the number a device of that store shows for this device
//	          and confirms (ConfirmStoreJoin; a mismatch declines the candidate) or declines (DeclineStoreJoin), the
//	          comparison choosing where the list shows more than one store. A store whose Genesis is this device's own
//	          island's, which its indexer holds once a move's handoff gave it the log, needs none, its log reaching
//	          what this device verified of its own; and neither does one whose Genesis names an owner device that this
//	          device's own island admits paired (bit 5) under the same identity key, the pairing having compared it.
//	          The person's word stands for that Genesis, whichever holder lists it, in memory, so a restart before the
//	          join compares again. A store a pre-approved auth key's bundle named needs none either, and the device
//	          admits itself there (storage_join_bundle.go)
//	keeps     a device whose own store holds anything that can't follow it stays with that store, however it was
//	          let in, and its status says so (storage_join_keep.go)
//	admission the store's device admits this device by an ordinary SidecarAdmit; each pass reads a chosen candidate's log
//	          again, and once it admits this device standing, unpaired, unsuspended and under its identity key, and
//	          still designates the holder, the join verifies: the holder source names the holder, storage.join keeps
//	          it with the Genesis the person compared, InUse moves to the network store under that Genesis
//	          (completeStoreJoin), then the status shows it joined, and the storage component reconciles
//	follow    a join to a different Genesis saves the verified destination pin before retiring the old authority
//	          and clients. The new composition follows that Genesis in its own authlog directory and stands once
//	          it verifies the pin, the holder and this device's admission. The selected store recovers its anchor on
//	          restart.
//
//	listen    a held network service lists its verified Genesis on evs/store while its own identity and the store's
//	          signed designation agree. Its socket registration ends when the service closes.
//	hosted    under a plan that hosts the network, an island joins the hosted log another of its stores brought there
//	          (storage_join_hosted.go)
//
// Not here, each its own track's: the admission request's delivery to the store's device and its first config key
// (§10.5's late delivery; the migration wizard), the island's move into the store and the island's close at the move's end rather
// than the join's (storage-moves; the storage component closes a store it no longer holds), the same-key join
// (config_admit.go and storage_log_routes.go, QD-1570 and QD-2028), and
// the screens and control methods that show a join and take the person's comparison (storage-sdk, the apps).
//
// Nothing here signs, admits or moves content. Nothing logs an id, a digest or a number (I-13). Safe for concurrent
// use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"
	"weak"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Every installed authority starts the join, and each entry it applies asks the holder again; neither blocks the
// follower's goroutine.
func init() {
	sidecarStorageForeground = (*Sidecar).RefreshStoreJoin
	readJoinedStoreAnchor = (*SidecarConfigFollower).joinedStoreStartupAnchor
	joinedLogAnchor = func(sidecar *Sidecar) (*SidecarAnchor, error) {
		// as last resolved, before any authority was installed over it: the log's own callbacks ask here, so nothing
		// is resolved again or told of a move
		tracker := sidecar.storeTracker()
		tracker.stateLock.Lock()
		inUse := tracker.inUse.clone()
		tracker.stateLock.Unlock()
		return sidecar.storageLogAnchor(inUse)
	}
	joinedStoreAnchorOf = (*Sidecar).joinedStorageAnchor
	checkJoinedStoreFollower = checkStorageJoinFollower
	keepJoinedStoreFloor = newStorageJoinFloorKeeper
	noteJoinedStoreState = (*SidecarConfigFollower).noteJoinedStoreState
	servesNetworkStore = func(sidecar *Sidecar) (bool, <-chan struct{}) {
		return sidecar.storageJoin().serves.Get()
	}
	storageJoinFollowerStanding = func(sidecar *Sidecar) {
		sidecar.storageJoin().signal(false)
		if component := sidecar.storageComponent(); component != nil {
			component.followerStanding()
		}
	}
	storageStatusHolderInUse = func(sidecar *Sidecar) *Id {
		identity := sidecar.currentIdentity()
		inUse, initialized := sidecar.storageJoinInUse()
		if identity == nil || !initialized || inUse.Mode != StorageModeNetwork || inUse.HolderId == nil || *inUse.HolderId == identity.SidecarId {
			return nil
		}
		return inUse.HolderId
	}
	storageJoinSwitching = (*Sidecar).storageSwitching
	fillStorageSwitching = (*Sidecar).fillStorageSwitchingOf
	memberReplicaJoinPending = func(sidecar *Sidecar) bool {
		return sidecar.storageJoin().rebinding.Load()
	}
	registerSidecarEntryListener(func(sidecar *Sidecar, entry *SidecarAuthorityEntry) {
		join := sidecar.storageJoin()
		// an install is a start: list at once
		join.signal(entry == nil)
		sidecar.startStorageJoin()
	})
}

// After installed config keys, a standing designation can use the config
// follower's generation or, failing that, the keychain's held generation.
func (self *Sidecar) indexerHeldConfigKey(repoId Id, generation uint64) *EvsRepoKey {
	if follower := self.ConfigFollower(); follower != nil {
		if key := follower.RepoKeyAt(generation); key != nil {
			return key
		}
	}
	return self.GkmHeldKey(repoId, generation)
}

var (
	// No candidate of that holder verified, or the person declined it: nothing to confirm.
	ErrStorageJoinUnknown = errors.New("storage join: no such store found and verified")
	// The number the person read on the store's device is not the one this device shows for that store: the
	// candidate is declined, and nothing of it is admitted or moved.
	ErrStorageJoinMismatch = errors.New("storage join: the safety numbers differ")
)

// Where a join stands.
type StorageJoinStage string

const (
	// Nothing to join: not Community, no island in use, or no list yet.
	StorageJoinIdle StorageJoinStage = "idle"
	// Listed, and no store indexer answered with a log that verified: none live, an island's mark, a Genesis that
	// did not match, or a log refused.
	StorageJoinOffline StorageJoinStage = "offline"
	// A store verified and waits for the person to compare its safety number.
	StorageJoinCompare StorageJoinStage = "compare"
	// The person chose a store and the switch to it is still pending.
	StorageJoinAdmission StorageJoinStage = "admission"
	// This device stays with its own store: it holds something, and nothing brings that to the network's yet
	// (storage_join_keep.go).
	StorageJoinKeepsOwn StorageJoinStage = "keeps_own"
	// The join verified: this device uses the network store.
	StorageJoinJoined StorageJoinStage = "joined"
)

// How a candidate came to need no comparison.
const (
	// Its Genesis is this device's own store's: the designating device's island, handed to its indexer.
	StorageJoinConfirmedOwn = "own"
	// Its Genesis names an owner device this device's own store admits paired under the same identity key.
	StorageJoinConfirmedPaired = "paired"
)

// One network store a list named.
type StorageJoinCandidate struct {
	// The listed holder, and the store Genesis hash its entry named.
	HolderId      Id
	GenesisSha256 []byte
	// Its log verified, its Genesis matching the entry and its state designating the holder.
	Verified bool
	// 60 digits over the Genesis and this device's identity key, "" until its log verified (FormatSafetyNumber).
	SafetyNumber string
	// The person confirmed it, or it needed no comparison (ConfirmedBy).
	Confirmed   bool
	ConfirmedBy string
	// The person declined it, or the numbers differed.
	Declined bool
	// The store's verified state admits this device standing, unpaired, under its identity key.
	Admitted bool
	// This device's own store holds something that couldn't follow it there, so it doesn't join
	// (storage_join_keep.go).
	KeepsOwn bool
	// The holder answered 409 local_store_moved naming the holder that took the store, nil for none.
	MovedTo *Id
	// Why the entry was refused, "" for none. Names no id or digest.
	Refused string
	// It was refused because this device has no connection to the platform, which alone reaches the store's device.
	Offline bool
	// The network's hosted store, whose log api holds: HolderId names the device that founded that log and holds nothing
	// (storage_join_hosted.go).
	Hosted bool
	// The list that last named it.
	ListedAt time.Time
	// Its holder did not answer the last read, though the list named it as serving.
	unanswered bool
	// The verified pin at which admission and designation were checked.
	head             *bridge.AuthPin
	networkId        Id
	joiningSidecarId Id
	joiningKeySha256 [sha256.Size]byte
	// The store an export brought back to this device, which is its holder: an island of its own, with no designation to
	// verify and no holder to follow (storage_restore.go).
	restored bool
	// The store in use itself, at the device whose full copy took the lost holder's place (storage_take_over.go).
	takesOver bool
}

// The store the candidate names once it is in use.
func (self *StorageJoinCandidate) storeRef() StorageStoreRef {
	if self.Hosted {
		return StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: slices.Clone(self.GenesisSha256)}
	}
	holderId := self.HolderId
	ref := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holderId, GenesisSha256: slices.Clone(self.GenesisSha256)}
	if self.restored {
		ref.Mode = StorageModeIsland
	}
	return ref
}

// A copy sharing nothing.
func (self *StorageJoinCandidate) clone() *StorageJoinCandidate {
	copied := *self
	copied.GenesisSha256 = slices.Clone(self.GenesisSha256)
	if self.head != nil {
		copied.head = proto.Clone(self.head).(*bridge.AuthPin)
	}
	if self.MovedTo != nil {
		movedTo := *self.MovedTo
		copied.MovedTo = &movedTo
	}
	return &copied
}

// The join as it stands.
type StorageJoinStatus struct {
	Stage StorageJoinStage
	// The network's tier as the last pass read it from the limits api answered, "" before an answer: a join runs on
	// Community ("free") alone.
	Tier string
	// The stores the last list named that were marked network, by holder.
	Candidates []*StorageJoinCandidate
	// The store indexer is offline: the last list named no store marked network that is live and whose log verified,
	// whatever it named marked island.
	Offline bool
	// The last list's entries marked network, live or not, and marked island: a screen tells a store indexer that is
	// down from a network that has none listed.
	NetworkEntries int
	IslandEntries  int
	// The last list's time, and how many lists ran.
	ListedAt time.Time
	Lists    uint64
	// The list itself failed, "" for none.
	ListError string
	// The join that verified, nil before.
	Joined *StorageJoinCandidate
	// This device is changing over from the store it used to the joined one, and its clients reach neither until that
	// ends: a read or a save fails as if the store were out of reach (ErrStorageStoreUnreachable), which a page words as
	// the storage moving.
	Switching bool
	// Within Switching, once it has gone on for SidecarStorageDeviceSettings.SwitchingWaitsAfter: the device that holds
	// the joined store, which doesn't answer, so the change goes on once it is online. Nil otherwise. A holder that
	// answers, or goes away again, is told by the storage event, not by the join's own. SidecarStorageState says all of
	// this too, and its event tells each change.
	SwitchingWaitsFor *Id
	// Within Switching: this device waits for the left store's answer to a write it had sent, which a person sees as the
	// last upload being finished, at most EvsSettings.RequestTimeout.
	FinishingWrites bool
}

// The candidate named holderId, nil for none.
func (self *StorageJoinStatus) Candidate(holderId Id) *StorageJoinCandidate {
	for _, candidate := range self.Candidates {
		if candidate.HolderId == holderId {
			return candidate
		}
	}
	return nil
}

// One Sidecar's join.
type storageJoin struct {
	sidecar weak.Pointer[Sidecar]
	// raised at each change, for WaitStoreJoin
	changes *MonitorValue[uint64]
	// one waiting wake for the loop
	wake chan struct{}
	// one pass at a time
	passLock sync.Mutex
	// guarded by passLock
	listIdentities  storageJoinListCache
	networkListener *StorageListener
	// whether networkListener stands, read with no lock
	serves              *MonitorValue[bool]
	stopNetworkListener func() bool
	// the last wait of the short schedule (storageListenRetry): for a listed store that did not answer, for the admission
	// of a join that the person confirmed and for a switch that something held up, 0 with none of them; under passLock
	answerRetry time.Duration
	// the last wait of the short schedule that a store takes once this device was told of it (toldWait), or our servers
	// while the storage has just begun to go there (lookForStoreUpgrade), 0 with none; under passLock
	toldRetry time.Duration
	// the last wait before another try to listen, 0 while it listens, and why the last try failed, "" for none
	listenRetry  time.Duration
	listenReason string
	// what answers for a store of this device's that moved up (storage_follow.go); under passLock
	moved      storageMovedListening
	transition *storageJoinTransition
	// a test's answer in place of closedIslandRepos, nil for it
	islandRepos func(ctx context.Context, source StorageStoreRef, sidecarId Id) (repos []*SidecarMigrationRepo, empty bool, err error)
	// this device going over to an island of its own, nil for none (storage_leave.go)
	leaving *storageLeaving
	// the Genesis of the store in use whose log, read at the island it became, says the store left this device
	takenBack []byte
	// when the move the tier asks for was last looked for (offerTierMove), zero for not under this tier
	tierMoveOfferedAt time.Time
	// when it is next looked for whether another device's store moved up while its holder answers (lookForStoreUpgrade),
	// zero for at once
	upgradeLookAt time.Time
	// when this member's own part of the storage's move is next looked for, for which store in use, and how long the look
	// after that waits (bringOwnPart)
	partInUse  *StorageStoreRef
	partLookAt time.Time
	partWait   time.Duration
	rebinding  atomic.Bool

	stateLock sync.Mutex
	started   bool
	installed bool
	// the kept join was read, once for the Sidecar's life
	// InUse was a network store another device holds, in this Sidecar's life
	usedNetwork bool
	// the tier the last pass read, "" before api answered
	tier string
	// the next pass lists at once, and asks api for the tier where nothing answered it yet
	forced    bool
	askLimits bool
	// a test's list in place of the socket's, nil for the socket's
	list       func(ctx context.Context) (*SocketListeners, error)
	candidates map[Id]*StorageJoinCandidate
	// the person's word on each store, by the Genesis compared, whichever holder lists it, for the Sidecar's life
	confirmed map[[sha256.Size]byte]bool
	declined  map[[sha256.Size]byte]bool
	listedAt  time.Time
	lists     uint64
	listError string
	offline   bool
	// the last list's entries marked network, live or not, and marked island
	networkEntries int
	islandEntries  int
	// when the next list is due, and the retry wait in force
	nextListAt time.Time
	retry      time.Duration
	joined     *StorageJoinCandidate
	// a pre-approved auth key's admission held for the store it names, and what stops its deadline, nil for none
	// (storage_join_bundle.go)
	bundle     *sidecarBundleAdmission
	stopBundle func()
	// a join completing: the holder source names its holder while InUse moves to it, and the status shows it joined
	// only once InUse moved, so whoever reads a join's status reads InUse at the store joined (storageJoinComplete)
	completing *StorageJoinCandidate
	// a retired client's writes are being waited for (AwaitRetiredStorageWrites)
	finishingWrites bool
	// the storage's event told this last (tellStorageApart)
	apartTold string
	// when the change of stores under way began, for as long as rebinding is set, and what stops its look at
	// SwitchingWaitsAfter
	switchingSince time.Time
	stopSwitching  func() bool
	// the mode and holder the last pass read, and whether the hosted store was in use, so a change reconciles once
	observed       bool
	observedMode   StorageMode
	observedId     *Id
	observedHosted bool
}

// This Sidecar's join, made at first use and dropped with the Sidecar.
func (self *Sidecar) storageJoin() *storageJoin {
	self.storageJoining.lock.Lock()
	defer self.storageJoining.lock.Unlock()
	join, ok := self.storageJoining.value.(*storageJoin)
	if !ok {
		join = &storageJoin{
			sidecar:    weak.Make(self),
			changes:    NewMonitorValue[uint64](0),
			serves:     NewMonitorValue(false),
			wake:       make(chan struct{}, 1),
			candidates: map[Id]*StorageJoinCandidate{},
			confirmed:  map[[sha256.Size]byte]bool{},
			declined:   map[[sha256.Size]byte]bool{},
		}
		self.storageJoining.value = join
	}
	return join
}

// Wakes the loop: forced lists at once, as a start or a foreground does; otherwise the pass only asks the holder again
// and lists when one is due.
func (self *storageJoin) signal(forced bool) {
	if forced {
		self.stateLock.Lock()
		self.forced = true
		self.stateLock.Unlock()
	}
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// Tells WaitStoreJoin's callers.
func (self *storageJoin) changed() {
	self.changes.Update(func(value uint64) uint64 {
		return value + 1
	})
}

// Starts the join's loop for the Sidecar's life, once. A Sidecar with no run context, a test's, runs passes itself.
func (self *Sidecar) startStorageJoin() {
	if self.ctx == nil || self.ctx.Err() != nil {
		return
	}
	join := self.storageJoin()
	join.stateLock.Lock()
	started := join.started
	join.started = true
	join.stateLock.Unlock()
	if started {
		return
	}
	go join.run(self.ctx, clockOrReal(self.clock))
}

// The loop: a pass, then a wait for its answer's time or a wake, until ctx ends or the Sidecar is gone.
func (self *storageJoin) run(ctx context.Context, clock Clock) {
	defer func() {
		self.passLock.Lock()
		defer self.passLock.Unlock()
		self.listIdentities.close()
		self.closeNetworkListener()
		self.moved.close()
	}()
	for {
		sidecar := self.sidecar.Value()
		if sidecar == nil || ctx.Err() != nil {
			return
		}
		release, err := sidecar.awaitWorkItem(ctx)
		if err != nil {
			return
		}
		wait := sidecar.storageJoinBundleWait(sidecar.storageJoinPass(ctx))
		release()
		// the wait holds no reference that would keep the Sidecar alive
		sidecar = nil
		stop := clock.AfterFunc(wait, func() {
			self.signal(false)
		})
		select {
		case <-ctx.Done():
			stop()
			return
		case <-self.wake:
			stop()
		}
	}
}

// Schedules a fresh list or a retry of the joined holder, and refreshes unknown limits first.
func (self *Sidecar) RefreshStoreJoin() {
	join := self.storageJoin()
	join.stateLock.Lock()
	join.askLimits = true
	join.stateLock.Unlock()
	join.signal(true)
	self.startStorageJoin()
}

// The join as it stands now.
func (self *Sidecar) StoreJoinStatus() *StorageJoinStatus {
	return self.storeJoinStatusSwitching(self.storageSwitching())
}

// StoreJoinStatus with the change of stores under way as the caller knows it. switching is read from the storage's status,
// so what fills that status asks here with nil: a source of it that asked for the change too would call itself for ever.
func (self *Sidecar) storeJoinStatusSwitching(switching *StorageSwitchingError) *StorageJoinStatus {
	join := self.storageJoin()
	join.stateLock.Lock()
	defer join.stateLock.Unlock()
	status := &StorageJoinStatus{
		Tier:           join.tier,
		Offline:        join.offline,
		NetworkEntries: join.networkEntries,
		IslandEntries:  join.islandEntries,
		ListedAt:       join.listedAt,
		Lists:          join.lists,
		ListError:      join.listError,

		Switching:       switching != nil,
		FinishingWrites: join.finishingWrites,
	}
	if switching != nil {
		status.SwitchingWaitsFor = switching.HolderId
	}
	if join.joined != nil {
		status.Joined = join.joined.clone()
	}
	for _, candidate := range join.candidates {
		status.Candidates = append(status.Candidates, candidate.clone())
	}
	slices.SortFunc(status.Candidates, func(a *StorageJoinCandidate, b *StorageJoinCandidate) int {
		return a.HolderId.Cmp(b.HolderId)
	})
	status.Stage = storageJoinStageOf(status)
	return status
}

// The stage a status shows.
func storageJoinStageOf(status *StorageJoinStatus) StorageJoinStage {
	if status.Joined != nil {
		return StorageJoinJoined
	}
	compare, keepsOwn := false, false
	for _, candidate := range status.Candidates {
		if !candidate.Verified || candidate.Declined {
			continue
		}
		if candidate.KeepsOwn {
			keepsOwn = true
			continue
		}
		if candidate.Confirmed {
			return StorageJoinAdmission
		}
		compare = true
	}
	switch {
	case keepsOwn:
		return StorageJoinKeepsOwn
	case compare:
		return StorageJoinCompare
	case status.Offline:
		return StorageJoinOffline
	}
	return StorageJoinIdle
}

// Waits until until holds of the join's status, answering it; ctx's error once ctx ends first.
func (self *Sidecar) WaitStoreJoin(ctx context.Context, until func(status *StorageJoinStatus) bool) (*StorageJoinStatus, error) {
	join := self.storageJoin()
	for {
		_, changed := join.changes.Get()
		status := self.StoreJoinStatus()
		if until(status) {
			return status, nil
		}
		select {
		case <-ctx.Done():
			return status, ctx.Err()
		case <-changed:
		}
	}
}

// The person compared the safety number of the store holderId lists, number as a device of that store shows it for
// this device, with the one this device shows (StorageJoinCandidate.SafetyNumber), on /dev/tty or in an app (origin,
// never MCP or a hook): equal digits confirm that store, its Genesis whichever holder lists it, and the join takes it
// once it admits this device; different ones decline it (ErrStorageJoinMismatch), as a pairing's mismatch cancels it.
// Anything but digits in number is ignored. The word stands for the Sidecar's life.
func (self *Sidecar) ConfirmStoreJoin(holderId Id, number string, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarActMode
	}
	digits := safetyNumberDigits(number)
	join := self.storageJoin()
	err := func() error {
		join.stateLock.Lock()
		defer join.stateLock.Unlock()
		if join.rebinding.Load() {
			return ErrStorageMoveOpen
		}
		candidate := join.candidates[holderId]
		if candidate == nil || !candidate.Verified || candidate.Declined || len(candidate.SafetyNumber) != sidecarSafetyNumberDigitCount {
			return ErrStorageJoinUnknown
		}
		genesisSha256 := [sha256.Size]byte(candidate.GenesisSha256)
		if subtle.ConstantTimeCompare(digits, []byte(candidate.SafetyNumber)) != 1 {
			join.declined[genesisSha256] = true
			delete(join.confirmed, genesisSha256)
			join.markWithLock(genesisSha256)
			return ErrStorageJoinMismatch
		}
		join.confirmed[genesisSha256] = true
		join.markWithLock(genesisSha256)
		return nil
	}()
	if errors.Is(err, ErrStorageJoinUnknown) {
		return err
	}
	join.changed()
	if err == nil {
		// the store may have admitted this device already
		join.signal(true)
		self.startStorageJoin()
	}
	return err
}

// What a person typed or an app passed of a safety number: its digits alone.
func safetyNumberDigits(number string) []byte {
	digits := make([]byte, 0, sidecarSafetyNumberDigitCount)
	for _, c := range []byte(number) {
		if '0' <= c && c <= '9' {
			digits = append(digits, c)
		}
	}
	return digits
}

// The person declined the store holderId lists (origin, never MCP or a hook): nothing of it is admitted or moved, and
// its Genesis stays declined, whichever holder lists it, for the Sidecar's life.
func (self *Sidecar) DeclineStoreJoin(holderId Id, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarActMode
	}
	join := self.storageJoin()
	join.stateLock.Lock()
	if join.rebinding.Load() {
		join.stateLock.Unlock()
		return ErrStorageMoveOpen
	}
	candidate := join.candidates[holderId]
	if candidate != nil {
		genesisSha256 := [sha256.Size]byte(candidate.GenesisSha256)
		join.declined[genesisSha256] = true
		delete(join.confirmed, genesisSha256)
		join.markWithLock(genesisSha256)
	}
	join.stateLock.Unlock()
	if candidate == nil {
		return ErrStorageJoinUnknown
	}
	join.changed()
	return nil
}

// Shows the person's word on genesisSha256 on each candidate listing it. Called under stateLock.
func (self *storageJoin) markWithLock(genesisSha256 [sha256.Size]byte) {
	for _, candidate := range self.candidates {
		if !bytes.Equal(candidate.GenesisSha256, genesisSha256[:]) {
			continue
		}
		switch {
		case self.declined[genesisSha256]:
			candidate.Declined, candidate.Confirmed, candidate.ConfirmedBy = true, false, ""
		case self.confirmed[genesisSha256]:
			candidate.Confirmed, candidate.ConfirmedBy = true, ""
		}
	}
}

// Installs the join's holder source where none is set (setStorageHolderSource), once: as the storage component opens, and
// at the first pass on a host without one.
func (self *Sidecar) installStorageJoinHolder() {
	join := self.storageJoin()
	join.stateLock.Lock()
	installed := join.installed
	join.installed = true
	join.stateLock.Unlock()
	if installed {
		return
	}
	// silently: the first pass's observation tells what moved (storageJoinObserve)
	self.storage.stateLock.Lock()
	if self.storage.limits.holderSource == nil {
		self.storage.limits.holderSource = self.storageJoinHolder
	}
	self.storage.stateLock.Unlock()
}

// The store in use, and whether it was read yet.
func (self *Sidecar) storageJoinInUse() (StorageStoreRef, bool) {
	inUse, initialized, _ := self.storageJoinTracked()
	return inUse, initialized
}

// InUse as the tracker holds it, whether it was taken, and whether it was taken while the mode was not known.
func (self *Sidecar) storageJoinTracked() (StorageStoreRef, bool, bool) {
	tracker := self.storeTracker()
	tracker.stateLock.Lock()
	defer tracker.stateLock.Unlock()
	return tracker.inUse.clone(), tracker.initialized, tracker.provisional
}

// InUse as the tracker holds it, else as record keeps it from before a restart, with no refresh of Current: the storage
// component asks while the mode moves.
func (self *Sidecar) storageKeptInUse(record *StorageStateRecord) StorageStoreRef {
	if inUse, initialized := self.storageJoinInUse(); initialized {
		return inUse
	}
	if record == nil || record.StoreInUse == nil {
		return StorageStoreRef{}
	}
	return StorageStoreRef(*record.StoreInUse).clone()
}

// Whether state is the log of the store ref names, as far as this device knows that store's Genesis.
func storageJoinStateOf(state *ConfigState, ref StorageStoreRef) bool {
	if len(ref.GenesisSha256) != sha256.Size {
		return true
	}
	return state.OnChain(&bridge.AuthPin{Version: 0, Chain: ref.GenesisSha256})
}

// The holder source (the file header's holder row): who holds the network store, with no I/O but storage.state's read
// before the store in use is first read. It names no device name: the store's config names it, which a joined device
// reads only once its follower follows that store.
func (self *Sidecar) storageJoinHolder() (*Id, string, bool) {
	identity := self.currentIdentity()
	if identity == nil {
		return nil, "", false
	}
	thisId := identity.SidecarId
	inUse, initialized, provisional := self.storageJoinTracked()
	if !initialized {
		// the store in use the record keeps, which the first read takes
		if record, err := self.storageStateRecord(); err == nil && record.StoreInUse != nil {
			inUse, initialized = StorageStoreRef(*record.StoreInUse).clone(), true
		}
	}
	state, _ := self.verifiedConfigState()
	answer := func(holderId Id) (*Id, string, bool) {
		id := holderId
		return &id, "", true
	}
	if takesOver := self.storageJoin().completingTakeOver(); takesOver != nil {
		return answer(*takesOver)
	}
	if initialized && inUse.Mode == StorageModeNetwork && inUse.HolderId != nil {
		holderId := *inUse.HolderId
		// the holder keeps the store until a move's handoff ends its holding (leaveHeldStore), and a retire or a
		// revocation of its designation ends the designation, never the holding (§7.9's store indexer paragraph)
		if holderId == thisId {
			record, err := self.storageStateRecord()
			if err == nil && record.IslandGiven && !record.StoreLeft && storageIslandTakenBack(state, inUse, thisId) {
				// nobody takes the island over any more
				return nil, "", false
			}
			// a storage that went from here to our servers is another device's once it went on from there: this device only
			// cleans up what is left of it
			if err != nil || !record.StoreLeft && !self.hostedRepos().goesOnward() {
				return answer(thisId)
			}
		}
		// another device's store: whom its own log designates, so a moved answer is followed only to that holder
		// (FollowStoreMoved); its holder while this device's verified state is not that store's log
		if state != nil && len(inUse.GenesisSha256) == sha256.Size && storageJoinStateOf(state, inUse) {
			if indexer, ok := state.StoreIndexer(); ok {
				return answer(indexer.SidecarId)
			}
		}
		return answer(holderId)
	}
	// this device's own store, its island, designates it, or another device that has yet to take it over: the island is
	// the network store in place
	ownStore := !initialized || (inUse.HolderId != nil && *inUse.HolderId == thisId)
	if state != nil && ownStore && (!initialized || storageJoinStateOf(state, inUse)) {
		if indexer, ok := state.StoreIndexer(); ok && (indexer.SidecarId == thisId || self.storageGivesIsland(state, inUse, thisId)) {
			return answer(thisId)
		}
	}
	// the hosted store, which a plan that ended leaves in use until its move home: whom its log designates holds the
	// network's store again. One taken for want of a known mode says nothing of where this device's log is
	if state != nil && initialized && !provisional && storageRefHosted(inUse) && len(inUse.GenesisSha256) == sha256.Size && storageJoinStateOf(state, inUse) {
		if indexer, ok := state.StoreIndexer(); ok {
			return answer(indexer.SidecarId)
		}
	}
	// a join that verified, or the one storage.join kept, until InUse moves to it
	join := self.storageJoin()
	join.stateLock.Lock()
	defer join.stateLock.Unlock()
	if join.completing != nil {
		return answer(join.completing.HolderId)
	}
	if join.joined != nil && !join.joined.Hosted {
		return answer(join.joined.HolderId)
	}
	return nil, "", false
}

// Whether this device holds its island and uses it: the store in use, or the one a first read would take, is an
// island this device holds.
func (self *Sidecar) storageJoinHoldsIsland() bool {
	identity := self.currentIdentity()
	if identity == nil {
		return false
	}
	inUse, initialized := self.storageJoinInUse()
	if !initialized {
		inUse = self.currentStoreRef()
	}
	return inUse.Mode == StorageModeIsland && inUse.HolderId != nil && *inUse.HolderId == identity.SidecarId
}

// The device settings, each value the default's where it is not positive.
func (self *Sidecar) storageJoinSettings() (*SidecarStorageSettings, *SidecarStorageDeviceSettings) {
	settings := self.storageSettings()
	defaults := DefaultSidecarStorageSettings().Device
	device := *defaults
	if settings.Device != nil {
		if 0 < settings.Device.ListenersListInterval {
			device.ListenersListInterval = settings.Device.ListenersListInterval
		}
		if 0 < settings.Device.ListenRetryInterval {
			device.ListenRetryInterval = settings.Device.ListenRetryInterval
		}
		if 0 < settings.Device.JoinReadPageCount {
			device.JoinReadPageCount = settings.Device.JoinReadPageCount
		}
		if 0 < settings.Device.JoinReadPageByteCount {
			device.JoinReadPageByteCount = settings.Device.JoinReadPageByteCount
		}
		if 0 < settings.Device.JoinReadTimeout {
			device.JoinReadTimeout = settings.Device.JoinReadTimeout
		}
		if 0 < settings.Device.HolderListTimeout {
			device.HolderListTimeout = settings.Device.HolderListTimeout
		}
	}
	return settings, &device
}

// The wait before a retry: HolderRetryInterval, doubling to HolderRetryMaxInterval, never past interval.
func (self *storageJoin) nextRetry(settings *SidecarStorageSettings, interval time.Duration) time.Duration {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	switch {
	case self.retry <= 0:
		self.retry = settings.HolderRetryInterval
	default:
		self.retry = min(2*self.retry, settings.HolderRetryMaxInterval)
	}
	if self.retry <= 0 {
		self.retry = DefaultSidecarStorageSettings().HolderRetryInterval
	}
	return min(self.retry, interval)
}

// The wait before a store that this device was told of is looked at again: one its holder handed over, whose new holder
// has yet to list it, or one that a pairing or a key vouches for, which has yet to admit this device. The other device is
// about to act as a rule, and may take days, so the waits start with ListenRetryInterval, doubling to
// HolderRetryInterval, once, and go on with the long schedule, both anew when a person opens the app here
// (RefreshStoreJoin). Under passLock.
func (self *storageJoin) toldWait(settings *SidecarStorageSettings, device *SidecarStorageDeviceSettings) time.Duration {
	if next := storageListenRetry(self.toldRetry, settings, device); self.toldRetry < next {
		self.toldRetry = next
		return min(next, device.ListenersListInterval)
	}
	return self.nextRetry(settings, device.ListenersListInterval)
}

// One pass (the file header): on Community, the holder asked again and, with an island in use, a list once one is
// due. Answers the wait before the next. Nothing here asks api but a person's refresh while the tier is not known: the
// storage component asks it, and the designation's act.
func (self *Sidecar) storageJoinPass(ctx context.Context) time.Duration {
	join := self.storageJoin()
	join.passLock.Lock()
	defer join.passLock.Unlock()
	return self.storageFollowPass(ctx, self.storageJoinPassWithLock(ctx))
}

// storageJoinPass but for the move this device followed or answers for. Under passLock.
func (self *Sidecar) storageJoinPassWithLock(ctx context.Context) time.Duration {
	join := self.storageJoin()
	join.listIdentities.stopTimer()
	defer join.armListIdentityExpiry()
	self.installStorageJoinHolder()
	if component := self.storageComponent(); component != nil {
		// first, whatever holds the rest up: an entry of the island's log may have refused a device whose stream is open
		component.followPairingListen()
	}
	settings, device := self.storageJoinSettings()
	interval := device.ListenersListInterval
	join.stateLock.Lock()
	forced, askLimits := join.forced, join.askLimits
	join.forced, join.askLimits = false, false
	join.stateLock.Unlock()
	if askLimits {
		// a person opened the app here, so what this device waits for is looked at soon again
		join.resetRetry()
		join.toldRetry = 0
	}
	if _, known := self.StorageLimits(); !known && askLimits && self.sidecarApi != nil {
		if err := self.refreshStorageLimits(ctx, self.sidecarApi); err != nil && ctx.Err() == nil {
			self.log.Infof("[storage]the join read no limits: %s", err)
		}
	}
	limits, known := self.StorageLimits()
	tier := ""
	if known {
		// a local Pro network joins as Community's does (§48.11)
		tier = storageLimitsStoreTier(limits)
	}
	join.stateLock.Lock()
	tierMoved := join.tier != tier
	join.tier = tier
	if tierMoved {
		// what the hosted log offered goes with the plan that named it
		maps.DeleteFunc(join.candidates, func(_ Id, candidate *StorageJoinCandidate) bool { return candidate.Hosted })
	}
	join.stateLock.Unlock()
	if tierMoved {
		join.tierMoveOfferedAt, join.upgradeLookAt = time.Time{}, time.Time{}
		join.listIdentities.close()
		join.changed()
	}
	if join.transition != nil {
		join.listIdentities.close()
		if known && tier != storageTierCommunity {
			join.closeNetworkListener()
		}
		if self.reconcileStorageJoin(ctx, tier) {
			self.storageJoinObserve()
			join.resetRetry()
			return interval
		}
		return join.transitionRetry(settings, device)
	}
	if join.leaving != nil || known && tier == storageTierCommunity && self.networkStoreLeft() {
		if !self.leaveNetworkStore(ctx) {
			return join.nextRetry(settings, interval)
		}
		join.resetRetry()
	}
	switch {
	case !known:
		// Discovery waits for the tier. A verified selection already saved by a join can still be restored.
		self.storageJoinRestore()
		return join.nextRetry(settings, interval)
	case tier != storageTierCommunity:
		self.storageJoinKeep()
		// before the island's own move is offered: whether another of the network's stores goes first
		joinsHosted, hostedWait := self.storageJoinHostedDue(), interval
		if joinsHosted {
			hostedWait = self.storageJoinWhenDue(forced || tierMoved, func() time.Duration {
				return self.storageJoinHostedList(ctx, settings, device)
			})
		}
		self.offerTierMove(ctx, interval)
		// what this person alone may bring after the storage once it is with our servers
		self.bringOwnPart(ctx)
		// After an upgrade this device's network store serves its devices until its move completes (D-EVS-80). A device
		// with no network store open stops listening here.
		if wait, waits := self.storageJoinServe(ctx, settings, device); waits {
			return wait
		}
		// A store another device held says where it went only while that device answers, and knows of the move.
		if wait, looks := self.lookForStoreUpgrade(ctx, settings, device, forced); looks {
			return min(wait, hostedWait)
		}
		if joinsHosted {
			return hostedWait
		}
		join.resetRetry()
		return interval
	}
	// a store in use taken while the tier was not known is provisional, and the first read of Current with the tier
	// known places it (storageRefreshMoves): the join judges where the content is, not where it was guessed to be
	if _, initialized, provisional := self.storageJoinTracked(); initialized && provisional {
		self.RefreshCurrentStore()
	}
	self.storageJoinRestore()
	if wait, arrives := self.arriveEnclaveStore(ctx, device); arrives {
		// the network's storage comes into this enclave, which others find once it has restarted (enclave_store_arrive.go)
		join.listIdentities.close()
		join.closeNetworkListener()
		return wait
	}
	self.leaveHeldStore(ctx)
	self.offerStoreTake(ctx)
	self.offerStorePush(ctx)
	self.offerTierMove(ctx, interval)
	self.bringOwnPart(ctx)
	self.storageJoinObserve()
	self.storageJoinKeep()
	if enclaveHolderPass != nil {
		enclaveHolderPass(ctx, self)
	}
	if wait, waits := self.storageJoinServe(ctx, settings, device); waits {
		// what waited for this device's own store needs no listener
		self.takeLeftNamed(ctx)
		return wait
	}
	if self.storageRestoredPass(ctx, settings, device) {
		join.resetRetry()
		return interval
	}
	if !self.storageJoinHoldsIsland() {
		join.listIdentities.close()
		if askLimits {
			retryCtx, cancel := context.WithTimeout(ctx, device.JoinReadTimeout)
			_ = self.RetryStoreHolder(retryCtx)
			cancel()
		}
		if self.followStoreTakenOver(ctx, settings, device) {
			join.resetRetry()
			return interval
		}
		if join.transition != nil {
			return join.transitionRetry(settings, device)
		}
		if wait, asked := self.askStoreTakenBack(ctx, settings, device); asked {
			return min(wait, interval)
		}
		if !self.takeLeftNamed(ctx) {
			return join.nextRetry(settings, interval)
		}
		join.resetRetry()
		return interval
	}
	carried, taken := self.carryLeftMerges(), self.takeQueueLeft(ctx)
	wait := self.storageJoinWhenDue(forced, func() time.Duration {
		return self.storageJoinBundleWait(self.storageJoinList(ctx, settings, device))
	})
	if !carried || !taken {
		return min(wait, join.nextRetry(settings, interval))
	}
	return wait
}

// Runs list where forced or its time asks for one, and answers the wait before the next. Under passLock.
func (self *Sidecar) storageJoinWhenDue(forced bool, list func() time.Duration) time.Duration {
	join := self.storageJoin()
	now := self.clock.Now()
	join.stateLock.Lock()
	due := forced || join.lists == 0 || !now.Before(join.nextListAt)
	wait := join.nextListAt.Sub(now)
	join.stateLock.Unlock()
	if !due {
		return wait
	}
	wait = list()
	join.stateLock.Lock()
	join.nextListAt = self.clock.Now().Add(wait)
	join.stateLock.Unlock()
	self.storageJoinObserve()
	self.storageJoinKeep()
	return wait
}

// Listens for the devices of the network store this device holds. Where it cannot yet, says why once and answers the
// wait before the next try. Under passLock.
func (self *Sidecar) storageJoinServe(ctx context.Context, settings *SidecarStorageSettings, device *SidecarStorageDeviceSettings) (wait time.Duration, waits bool) {
	join := self.storageJoin()
	err := self.storageJoinListen(ctx, settings, device.JoinReadTimeout)
	if err == nil {
		join.listenRetry, join.listenReason = 0, ""
		return 0, false
	}
	// An open network service waiting for its listener has left discovery.
	join.listIdentities.close()
	if reason := err.Error(); reason != join.listenReason && ctx.Err() == nil {
		join.listenReason = reason
		self.log.Infof("[storage]the network's store does not listen for its devices yet: %s", reason)
	}
	return join.nextListenRetry(settings, device), true
}

// The wait before the next try to listen (ListenRetryInterval). Under passLock.
func (self *storageJoin) nextListenRetry(settings *SidecarStorageSettings, device *SidecarStorageDeviceSettings) time.Duration {
	self.listenRetry = storageListenRetry(self.listenRetry, settings, device)
	return self.listenRetry
}

// The wait after one of last, 0 for none yet: ListenRetryInterval, doubling to HolderRetryInterval.
func storageListenRetry(last time.Duration, settings *SidecarStorageSettings, device *SidecarStorageDeviceSettings) time.Duration {
	most := settings.HolderRetryInterval
	if most <= 0 {
		most = DefaultSidecarStorageSettings().HolderRetryInterval
	}
	return min(max(2*last, device.ListenRetryInterval), most)
}

// Advertises the open network store under the Genesis its sequencer verified. Closed stores and islands
// use no network listener. A network store that is still becoming ready answers why, and is tried again soon.
func (self *Sidecar) storageJoinListen(ctx context.Context, settings *SidecarStorageSettings, timeout time.Duration) error {
	join := self.storageJoin()
	component := self.storageComponent()
	if component == nil {
		join.closeNetworkListener()
		return nil
	}
	component.stateLock.Lock()
	service, held := component.service.(storageHeldNetwork)
	network := component.network
	component.stateLock.Unlock()
	if !held || !network || service.Context().Err() != nil {
		if join.networkListener != nil {
			join.closeNetworkListener()
			// a store that became this device's island lists itself as one now that the network's listing ended
			component.followerStanding()
		}
		return nil
	}

	if self.storeLogArrives(ctx, component) {
		join.closeNetworkListener()
		return nil
	}
	listenCtx, cancel := context.WithTimeout(ctx, timeout)
	stop := context.AfterFunc(service.Context(), cancel)
	defer stop()
	defer cancel()
	state, gate, err := service.networkListenState(listenCtx)
	identity := self.currentIdentity()
	now := self.clock.Now()
	if err != nil {
		join.closeNetworkListener()
		return err
	}
	giving := self.givesHeldStore()
	genesis := storageJoinListenGenesis(state, identity, now, giving)
	if genesis == nil {
		join.closeNetworkListener()
		return errors.New("its log does not name this device as the store's")
	}
	if !state.OnChain(gate.Pin) || !bytes.Equal(genesis, storageJoinListenGenesis(gate.Config, identity, now, giving)) {
		join.closeNetworkListener()
		return errors.New("its gate does not hold the log's newest state")
	}
	if listener := join.networkListener; listener != nil && listener.service == service {
		select {
		case <-listener.served:
		default:
			listener.StoreChanged()
			return nil
		}
	}
	join.closeNetworkListener()
	if err := self.storageJoinConnected(service.NetworkId(), identity); err != nil {
		return err
	}
	listener, err := NewStorageListener(listenCtx, &StorageListenerArgs{
		Sidecar: self, Service: service, Mark: SocketStoreAppModeNetwork, StoreGenesis: genesis, Settings: settings,
	})
	if err != nil {
		return err
	}
	join.networkListener = listener
	join.serves.Set(true)
	join.stopNetworkListener = context.AfterFunc(service.Context(), func() { _ = listener.Close() })
	return nil
}

// Whether the socket can register evs/store as identity in networkId now.
func (self *Sidecar) storageJoinConnected(networkId Id, identity *SidecarIdentity) error {
	socket := self.socketComponent()
	if socket == nil {
		return &SocketCodeError{Err: ErrSocketUnavailable}
	}
	generation, _, _ := socket.current()
	if generation == nil || generation.identity == nil || identity == nil || generation.identity.NetworkId != networkId ||
		generation.identity.SidecarId != identity.SidecarId ||
		!bytes.Equal(generation.identity.IdentityPublicKey, identity.IdentityPublicKey) {
		return errors.New("this device is not connected")
	}
	return nil
}

// Stops and closes the current network listener, if any.
func (self *storageJoin) closeNetworkListener() {
	if self.networkListener != nil {
		self.stopNetworkListener()
		_ = self.networkListener.Close()
		self.networkListener, self.stopNetworkListener = nil, nil
		self.serves.Set(false)
	}
}

// Returns the Genesis to advertise while this identity remains eligible to serve the network store: the store indexer,
// or the device that still holds the store the store indexer takes over (giving).
func storageJoinListenGenesis(state *ConfigState, identity *SidecarIdentity, now time.Time, giving bool) []byte {
	if state == nil || identity == nil || state.NetworkId() != identity.NetworkId {
		return nil
	}
	// Holding the ciphertext requires a standing designated identity. A paired daemon can hold it without client access.
	_, standing := state.standingSidecar(identity.SidecarId, max(state.timeMs, now.UnixMilli()))
	if !standing || state.Suspended(identity.SidecarId) || !state.IdentityKeyMatches(identity.SidecarId, identity.IdentityPublicKey) {
		return nil
	}
	indexer, ok := state.StoreIndexer()
	if !ok || indexer.SidecarId != identity.SidecarId && !giving {
		return nil
	}
	return state.genesisChain[:]
}

// Ends a retry's doubling.
func (self *storageJoin) resetRetry() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.retry = 0
}

// Reads the mode and holder StorageMode gives, and where they moved since the last pass re-reads Current and has the
// storage component open or close the store it holds: a designation of this device, a join, a move or a removal. A join
// of the hosted log moves neither, since the plan's mode came first, so the store in use is read beside them: the
// island it leaves closes, and opens again as its merge's source.
func (self *Sidecar) storageJoinObserve() {
	mode, holderId, _ := self.storageModeAndHolder()
	inUse, initialized := self.storageJoinInUse()
	hosted := initialized && storageRefHosted(inUse)
	join := self.storageJoin()
	join.stateLock.Lock()
	first := !join.observed
	moved := first || join.observedMode != mode || (join.observedId == nil) != (holderId == nil) ||
		(holderId != nil && *join.observedId != *holderId) || join.observedHosted != hosted
	join.observed = true
	join.observedHosted = hosted
	join.observedMode = mode
	join.observedId = holderId
	join.stateLock.Unlock()
	// the first pass reconciles only a network store, which the component may have opened before this source was set
	if !moved || (first && mode != StorageModeNetwork) {
		return
	}
	self.RefreshCurrentStore()
	if component := self.storageComponent(); component != nil {
		component.reconcile()
	}
	self.StorageChanged()
	join.changed()
}

// One list and the reads it asks for (the file header's list, read, compare and admission rows). Answers the wait
// before the next list.
func (self *Sidecar) storageJoinList(ctx context.Context, settings *SidecarStorageSettings, device *SidecarStorageDeviceSettings) time.Duration {
	join := self.storageJoin()
	identity := self.currentIdentity()
	networkId := self.NetworkId()
	if identity == nil || networkId == nil {
		return device.ListenersListInterval
	}
	listing, err := self.storageJoinListed(ctx, *networkId, identity.SidecarId)
	now := self.clock.Now()
	if err != nil || listing == nil {
		return self.storageJoinListFailed(ctx, now, "the listeners list failed", err, settings, device)
	}

	// each holder the list names live, under the Genesis its entry names, with the person's word on that Genesis
	join.stateLock.Lock()
	kept := map[Id]*StorageJoinCandidate{}
	for holderId, entry := range listing.entries {
		candidate := join.candidates[holderId]
		if candidate == nil || !bytes.Equal(candidate.GenesisSha256, entry.genesis[:]) {
			candidate = &StorageJoinCandidate{HolderId: holderId, GenesisSha256: slices.Clone(entry.genesis[:])}
		} else {
			candidate = candidate.clone()
		}
		candidate.ListedAt = now
		genesisSha256 := [sha256.Size]byte(candidate.GenesisSha256)
		candidate.Declined = join.declined[genesisSha256]
		candidate.Confirmed = !candidate.Declined && join.confirmed[genesisSha256]
		candidate.ConfirmedBy = ""
		kept[holderId] = candidate
	}
	join.stateLock.Unlock()

	own, ownState := self.storageJoinOwnStore()
	keepsOwn := self.storageJoinKeepsOwn(ctx)
	for holderId, candidate := range kept {
		if candidate.Declined {
			continue
		}
		entry, err := listing.entries[holderId].listener()
		var verified *storageJoinVerified
		if err == nil {
			readCtx, cancel := context.WithTimeout(ctx, device.JoinReadTimeout)
			verified, err = self.storageJoinRead(readCtx, *networkId, entry, settings, device)
			cancel()
			if err != nil && ctx.Err() == nil {
				// the person sees a refusal's words alone, so the log keeps what failed
				self.log.Infof("[storage]a listed store was not read: %s", err)
			}
		}
		candidate.MovedTo = nil
		candidate.head = nil
		candidate.Verified, candidate.Admitted, candidate.KeepsOwn, candidate.Refused = false, false, false, ""
		candidate.Offline = errors.Is(err, ErrSocketOffline)
		candidate.unanswered = storageJoinUnanswered(err)
		var moved *StorageLogMovedError
		switch {
		case errors.As(err, &moved):
			movedTo := moved.Holder
			candidate.MovedTo = &movedTo
			candidate.Refused = "the holder answered that the store moved"
		case err != nil:
			candidate.Refused = storageJoinRefusal(err)
		case bytes.Equal(own, verified.genesisSha256[:]) && !verified.holds(ownState.Pin()):
			// this device's own store, served from a copy short of what this device already verified: a rollback
			candidate.Refused = "the store's log is behind this device's own"
		default:
			if !self.storageJoinJudge(candidate, verified, identity, *networkId, now) {
				break
			}
			candidate.KeepsOwn = keepsOwn(verified.genesisSha256[:])
			keyNames := self.storageJoinKeyNames(verified, *networkId)
			if keyNames && !candidate.Admitted {
				// the store this device's pre-approved key names: it admits itself there (storage_join_bundle.go)
				admitted, refused := self.admitByStoreBundle(ctx, *networkId, entry, verified, settings, device)
				candidate.Refused = refused
				if admitted != nil && self.storageJoinKeyNames(admitted, *networkId) {
					candidate.head = admitted.state.Pin()
					candidate.Admitted = storageJoinAdmits(admitted.state, identity, self.clock.Now())
				}
			}
			if !candidate.Confirmed {
				switch {
				case bytes.Equal(own, verified.genesisSha256[:]):
					candidate.Confirmed, candidate.ConfirmedBy = true, StorageJoinConfirmedOwn
				case storageJoinPairedWith(ownState, verified.genesis, now):
					candidate.Confirmed, candidate.ConfirmedBy = true, StorageJoinConfirmedPaired
				case keyNames:
					candidate.Confirmed, candidate.ConfirmedBy = true, StorageJoinConfirmedAuthKey
				}
			}
		}
	}

	return self.storageJoinDecide(ctx, kept, true, listing.networkEntries, listing.islandEntries, now, settings, device)
}

// The stores of other devices of the network that evs/store's listeners list names now; nil for no list. Under the join's
// passLock, with the identities that its passes checked.
func (self *Sidecar) storageJoinListed(ctx context.Context, networkId Id, localId Id) (*storageJoinListing, error) {
	return self.storageJoinListedWith(ctx, networkId, localId, &self.storageJoin().listIdentities)
}

// The same for whoever isn't in a pass of the join, whose identities nobody else may touch: an empty one for no list, whose
// holders' keys live until release.
func (self *Sidecar) storageJoinListedApart(ctx context.Context, networkId Id, localId Id) (listing *storageJoinListing, release func(), returnErr error) {
	cache := &storageJoinListCache{}
	listing, err := self.storageJoinListedWith(ctx, networkId, localId, cache)
	if err != nil {
		cache.close()
		return nil, nil, err
	}
	if listing == nil {
		listing = newStorageJoinListing()
	}
	return listing, cache.close, nil
}

// The stores that evs/store's listeners list names now, with cache's identities: asked of the network where no list is
// installed. Nil for no list.
func (self *Sidecar) storageJoinListedWith(ctx context.Context, networkId Id, localId Id, cache *storageJoinListCache) (*storageJoinListing, error) {
	join := self.storageJoin()
	join.stateLock.Lock()
	list := join.list
	join.stateLock.Unlock()
	if list == nil {
		return self.storageJoinDiscover(ctx, networkId, localId, cache)
	}
	listeners, err := list(ctx)
	if err != nil || listeners == nil {
		return nil, err
	}
	listing := newStorageJoinListing()
	for i, listener := range listeners.Listeners {
		if listener != nil {
			listing.offer(localId, storageJoinListingRow(listener.SidecarId, listener.AppMode, listener.StoreGenesis,
				listener.Serving && !listener.Draining, uint64(i)), BlobOf(listener.IdentityPublicKey))
		}
	}
	return listing, nil
}

// Records a list that failed, reason its words for the person, and answers the wait before the next.
func (self *Sidecar) storageJoinListFailed(ctx context.Context, now time.Time, reason string, cause error, settings *SidecarStorageSettings, device *SidecarStorageDeviceSettings) time.Duration {
	join := self.storageJoin()
	join.stateLock.Lock()
	join.listedAt = now
	join.lists += 1
	join.listError = reason
	join.offline = true
	join.stateLock.Unlock()
	join.changed()
	if cause != nil && ctx.Err() == nil {
		self.log.Infof("[storage]the join's list failed: %s", cause)
	}
	return join.nextRetry(settings, device.ListenersListInterval)
}

// Fills candidate, whose Genesis verified is under, with what the log says of this device: its safety number, whether
// the store admits it, and the pin both stood at. False, with why, for a log short of the pin a join of it recorded.
func (self *Sidecar) storageJoinJudge(candidate *StorageJoinCandidate, verified *storageJoinVerified, identity *SidecarIdentity, networkId Id, now time.Time) bool {
	if anchor, err := self.storageLogAnchor(candidate.storeRef()); err != nil || (anchor != nil && !verified.holds(anchor.Head)) {
		candidate.Refused = "the store's log does not reach the recorded join pin"
		return false
	}
	if !isSigningKeyLength(identity.IdentityPublicKey) {
		candidate.Refused = "no safety number for this device's identity key"
		return false
	}
	number, err := SafetyNumber(verified.genesisSha256[:], bridge.SigningKeyHash(identity.IdentityPublicKey))
	if err != nil {
		candidate.Refused = "no safety number for this device's identity key"
		return false
	}
	candidate.Verified = true
	candidate.head = verified.state.Pin()
	candidate.networkId = networkId
	candidate.joiningSidecarId = identity.SidecarId
	candidate.joiningKeySha256 = sha256.Sum256(identity.IdentityPublicKey)
	candidate.SafetyNumber = number
	candidate.Admitted = storageJoinAdmits(verified.state, identity, now)
	return true
}

// Keeps a list's candidates under the person's word on each, and completes the join of the one confirmed and admitted.
// offline is what a list with no store that verified says of the store indexer. Answers the wait before the next list.
func (self *Sidecar) storageJoinDecide(ctx context.Context, kept map[Id]*StorageJoinCandidate, offline bool, networkEntries int, islandEntries int, now time.Time, settings *SidecarStorageSettings, device *SidecarStorageDeviceSettings) time.Duration {
	join := self.storageJoin()
	// what the person decided while the reads ran stands over what they saw
	join.stateLock.Lock()
	moved, admission, unanswered := false, false, false
	var chosen *StorageJoinCandidate
	holderIds := slices.SortedFunc(func(yield func(Id) bool) {
		for holderId := range kept {
			if !yield(holderId) {
				return
			}
		}
	}, func(a Id, b Id) int { return a.Cmp(b) })
	for _, holderId := range holderIds {
		candidate := kept[holderId]
		genesisSha256 := [sha256.Size]byte(candidate.GenesisSha256)
		if join.declined[genesisSha256] {
			candidate.Declined, candidate.Confirmed, candidate.ConfirmedBy = true, false, ""
		} else if !candidate.Confirmed && join.confirmed[genesisSha256] {
			candidate.Confirmed = true
		}
		if candidate.MovedTo != nil {
			moved = true
		}
		unanswered = unanswered || candidate.unanswered && !candidate.Declined
		if !candidate.Verified || candidate.Declined {
			continue
		}
		offline = false
		switch {
		case candidate.KeepsOwn:
			// a later list looks again: what this device holds may be gone by then
		case candidate.Confirmed && candidate.Admitted && chosen == nil:
			chosen = candidate.clone()
		case candidate.Confirmed && candidate.ConfirmedBy == "":
			admission = true
		case candidate.Confirmed:
			// no person compared it, so nobody waits here for the other device's admission
			moved = true
		}
	}
	join.candidates = kept
	join.listedAt = now
	join.lists += 1
	join.listError = ""
	join.offline = offline
	join.networkEntries = networkEntries
	join.islandEntries = islandEntries
	join.stateLock.Unlock()
	join.changed()
	self.tellStorageApart()

	if chosen != nil && self.storageJoinComplete(ctx, chosen) {
		join.resetRetry()
		return device.ListenersListInterval
	}
	if join.transition != nil {
		// the switch has begun, and its own passes go on with it
		join.resetRetry()
		return join.transitionRetry(settings, device)
	}
	wait := device.ListenersListInterval
	if moved {
		// a handoff, or an admission that a pairing or a key brings: soon at first, and then on the long schedule
		wait = join.toldWait(settings, device)
	} else {
		join.resetRetry()
		join.toldRetry = 0
	}
	if !unanswered && !admission && chosen == nil {
		join.answerRetry = 0
		return wait
	}
	// a store that did not answer, the admission of a person's confirmed join and a switch that something held up: each
	// has somebody waiting here
	join.answerRetry = storageListenRetry(join.answerRetry, settings, device)
	return min(wait, join.answerRetry)
}

// The wait before a switch that has begun goes on. A step of its own, which a move or an enrollment holds up for a
// moment, goes again as a store that did not answer is asked; once the new clients run, their follower's standing wakes
// the pass (storageJoinFollowerStanding), and the long schedule stands behind it. Under passLock.
func (self *storageJoin) transitionRetry(settings *SidecarStorageSettings, device *SidecarStorageDeviceSettings) time.Duration {
	if self.transition != nil && !self.transition.started {
		self.answerRetry = storageListenRetry(self.answerRetry, settings, device)
		return min(self.answerRetry, device.ListenersListInterval)
	}
	return self.nextRetry(settings, device.ListenersListInterval)
}

// This device's own store's Genesis hash and verified state, its island's while it holds one; nil for none, or for a
// verified state that is not the store in use's log.
func (self *Sidecar) storageJoinOwnStore() ([]byte, *ConfigState) {
	state, err := self.verifiedConfigState()
	if err != nil {
		return nil, nil
	}
	if inUse, initialized := self.storageJoinInUse(); initialized && !storageJoinStateOf(state, inUse) {
		return nil, nil
	}
	return slices.Clone(state.genesisChain[:]), state
}

// Whether state, this device's own store's, admits genesis's owner device paired (bit 5), standing, under the
// Genesis's owner identity key: the pairing compared that key, which signs the store's Genesis.
func storageJoinPairedWith(state *ConfigState, genesis *bridge.Genesis, now time.Time) bool {
	if state == nil || genesis == nil {
		return false
	}
	ownerId, err := IdFromBytes(genesis.GetOwnerSidecarId())
	if err != nil {
		return false
	}
	row, standing := state.standingSidecar(ownerId, max(state.timeMs, now.UnixMilli()))
	return standing && configRowPaired(row) && state.IdentityKeyMatches(ownerId, genesis.GetOwnerIdentityPublicKey())
}

// Whether state admits this device standing, unpaired, unsuspended and under its identity key.
func storageJoinAdmits(state *ConfigState, identity *SidecarIdentity, now time.Time) bool {
	row, standing := state.standingSidecar(identity.SidecarId, max(state.timeMs, now.UnixMilli()))
	return standing && !configRowPaired(row) && !state.Suspended(identity.SidecarId) &&
		state.IdentityKeyMatches(identity.SidecarId, identity.IdentityPublicKey)
}

// A fresh follower must reach the joined store's pinned head before it can publish readiness.
func (self *Sidecar) storageJoinComplete(ctx context.Context, candidate *StorageJoinCandidate) bool {
	if ctx.Err() != nil || !candidate.Verified || !candidate.Confirmed || !candidate.Admitted || candidate.KeepsOwn ||
		!self.storageJoinIdentityMatches(candidate) {
		return false
	}
	if _, err := self.refreshCurrentStore(); err != nil {
		return false
	}
	// the island this device leaves keeps its content outside the store it joins: its merge is recorded while the
	// island's verified log still lists its repos, and a record that fails holds the join (storage_migrate_designate.go)
	merge, err := self.proposeIslandMerge(ctx, candidate.storeRef())
	if err != nil {
		self.log.Warningf("[storage]the island's move into the joined store was not recorded: %s", err)
		return false
	}
	follower := self.ConfigFollower()
	return follower != nil && self.startStorageJoinTransition(ctx, candidate, follower, merge)
}

// Saves the joined holder and Genesis for restart and notifies storage observers.
func (self *Sidecar) keepCompletedStorageJoin(candidate *StorageJoinCandidate) {
	holderId := candidate.HolderId
	if candidate.restored || candidate.Hosted {
		// storage.state's store in use names it, and it is no other device's
		self.StorageChanged()
		self.storageJoin().changed()
		return
	}
	if err := self.writeStorageJoinRecord(&storageJoinRecord{HolderId: holderId, GenesisSha256: slices.Clone(candidate.GenesisSha256)}); err != nil &&
		!errors.Is(err, errStorageStateNoNetwork) {
		self.log.Warningf("[storage]the joined store was not kept: %s", err)
	}
	if mode, _, _ := self.storageModeAndHolder(); mode == StorageModeNetwork {
		if err := self.updateStorageStateRecord(func(record *StorageStateRecord) {
			record.LastMode = string(StorageModeNetwork)
			record.LastHolderId = &holderId
			record.LastHolder = ""
		}); err != nil && !errors.Is(err, errStorageStateNoNetwork) {
			self.log.Warningf("[storage]the joined store's mode was not kept: %s", err)
		}
	}
	self.StorageChanged()
	self.storageJoin().changed()
}

// Tries to select the verified holder while the candidate still matches the enrollment.
func (self *Sidecar) moveToVerifiedStorageJoin(candidate *StorageJoinCandidate) bool {
	// An enrollment change can wait for the worker that is completing this join.
	if !self.enrollLock.TryLock() {
		return false
	}
	defer self.enrollLock.Unlock()
	if !self.storageJoinIdentityMatches(candidate) {
		return false
	}
	if candidate.restored {
		err := self.completeStoreRestore(candidate.GenesisSha256)
		if err != nil && !errors.Is(err, ErrStorageMoveOpen) {
			self.log.Warningf("[storage]the store an export brought back did not come into use: %s", err)
		}
		return err == nil
	}
	join := self.storageJoin()
	join.stateLock.Lock()
	if join.declined[[sha256.Size]byte(candidate.GenesisSha256)] {
		join.stateLock.Unlock()
		return false
	}
	if candidate.Hosted {
		join.stateLock.Unlock()
		_, err := self.completeHostedStoreJoin(candidate.GenesisSha256)
		if err != nil && !errors.Is(err, ErrStorageMoveOpen) {
			self.log.Warningf("[storage]the join verified and the store in use did not move: %s", err)
		}
		return err == nil
	}
	join.completing = candidate.clone()
	join.stateLock.Unlock()
	_, err := self.completeStoreJoin(candidate.GenesisSha256, &candidate.HolderId)
	join.stateLock.Lock()
	join.completing = nil
	join.stateLock.Unlock()
	if err != nil && !errors.Is(err, ErrStorageMoveOpen) {
		self.log.Warningf("[storage]the join verified and the store in use did not move: %s", err)
	}
	return err == nil
}

// Records the completed join in memory and marks a network store as used.
func (self *Sidecar) markStorageJoinComplete(candidate *StorageJoinCandidate) {
	if candidate.restored {
		return
	}
	join := self.storageJoin()
	join.stateLock.Lock()
	join.joined = candidate.clone()
	join.usedNetwork = !candidate.Hosted
	join.stateLock.Unlock()
}

// The network store a join verified, kept beside storage.state (storageStateStore's directory), sealed as it is: its
// holder and the Genesis the person compared, so a restart uses that store again with no second comparison
// (storageJoinRestore). Written at a join, and rewritten as InUse moves to another network store; removed once InUse
// leaves the network store (storageJoinKeep).
type storageJoinRecord struct {
	Version       int    `json:"version"`
	HolderId      Id     `json:"holder_id"`
	GenesisSha256 []byte `json:"genesis_sha256"`
}

const (
	storageJoinRecordName         = "storage.join"
	storageJoinRecordVersion      = 1
	storageJoinRecordMaxByteCount = 4 * 1024
)

// The kept join, nil for none. ErrSidecarStoreFailed where it fails to open or decode.
func (self *Sidecar) readStorageJoinRecord() (*storageJoinRecord, error) {
	store, _, err := self.storageStateStore()
	if err != nil {
		return nil, err
	}
	reader, err := store.Open(storageJoinRecordName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: storage.join: %w", ErrSidecarStoreFailed, err)
	}
	defer reader.Close()
	content, err := io.ReadAll(io.LimitReader(reader, storageJoinRecordMaxByteCount+1))
	if err != nil || storageJoinRecordMaxByteCount < len(content) {
		return nil, fmt.Errorf("%w: storage.join does not read", ErrSidecarStoreFailed)
	}
	record := &storageJoinRecord{}
	if err := json.Unmarshal(content, record); err != nil || record.Version != storageJoinRecordVersion ||
		record.HolderId == (Id{}) || len(record.GenesisSha256) != sha256.Size {
		return nil, fmt.Errorf("%w: storage.join does not decode", ErrSidecarStoreFailed)
	}
	return record, nil
}

// Keeps record, durably; nil removes it.
func (self *Sidecar) writeStorageJoinRecord(record *storageJoinRecord) error {
	store, _, err := self.storageStateStore()
	if err != nil {
		return err
	}
	if record == nil {
		return store.Remove(storageJoinRecordName)
	}
	record.Version = storageJoinRecordVersion
	content, err := json.Marshal(record)
	if err != nil {
		return err
	}
	writer, err := store.Create(storageJoinRecordName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(content); err != nil {
		return err
	}
	return writer.Commit()
}

// Only the sealed join pin and a standing follower can restore a completed join. The older
// storage.join record describes a holder and Genesis but carries no proof of its log head.
func (self *Sidecar) storageJoinRestore() {
	join := self.storageJoin()
	join.stateLock.Lock()
	joined := join.joined != nil
	join.stateLock.Unlock()
	if !joined {
		self.restoreSelectedStorageJoin()
	}
}

// After each pass's observation: storage.join follows the joined store to the holder InUse names as a move hands it
// on, the Genesis compared kept, and goes, with the join, once InUse leaves the network store it used in this Sidecar's
// life, as a removal or an upgrade's end leaves it.
func (self *Sidecar) storageJoinKeep() {
	identity := self.currentIdentity()
	inUse, initialized, provisional := self.storageJoinTracked()
	if identity == nil || !initialized || provisional || inUse.Mode == "" {
		return
	}
	network := inUse.Mode == StorageModeNetwork && inUse.HolderId != nil && *inUse.HolderId != identity.SidecarId
	verifiedSelection := false
	if network {
		if follower := self.ConfigFollower(); follower != nil {
			selection, state := follower.verifiedStoreSelection()
			ref, active := self.storeTracker().activeSelection(selection, false)
			verifiedSelection = state != nil && active && ref.Equal(inUse)
		}
	}
	join := self.storageJoin()
	join.stateLock.Lock()
	joined := join.joined
	left := joined != nil && !joined.Hosted && join.usedNetwork && (!network ||
		(len(inUse.GenesisSha256) != 0 && !bytes.Equal(joined.GenesisSha256, inUse.GenesisSha256))) ||
		joined != nil && joined.Hosted && !storageRefHosted(inUse)
	if network {
		join.usedNetwork = true
	}
	var moved *StorageJoinCandidate
	if verifiedSelection && !left && joined != nil && joined.HolderId != *inUse.HolderId {
		moved = joined.clone()
		moved.HolderId = *inUse.HolderId
		join.joined = moved
	}
	if left {
		join.joined = nil
		join.usedNetwork = false
	}
	join.stateLock.Unlock()
	switch {
	case moved != nil:
		if err := self.writeStorageJoinRecord(&storageJoinRecord{HolderId: moved.HolderId, GenesisSha256: slices.Clone(moved.GenesisSha256)}); err != nil {
			self.log.Warningf("[storage]the store in use was not kept: %s", err)
		}
		join.changed()
	case left:
		if err := self.writeStorageJoinRecord(nil); err != nil {
			self.log.Warningf("[storage]the ended join was not removed: %s", err)
		}
		join.changed()
	}
}

// Whether err, a listed store's read, says that its holder did not answer, rather than what it answered or that the
// listing names no store to read.
func storageJoinUnanswered(err error) bool {
	var refused *storageJoinRefusedError
	var moved *StorageLogMovedError
	var apiError *SidecarApiError
	return err != nil && !errors.As(err, &refused) && !errors.As(err, &moved) && !errors.As(err, &apiError)
}

// A refusal's words, naming no id or digest.
func storageJoinRefusal(err error) string {
	var refused *storageJoinRefusedError
	var offline *EvsHolderOfflineError
	var apiError *SidecarApiError
	switch {
	case errors.As(err, &refused):
		return refused.reason
	case errors.Is(err, ErrSocketOffline):
		return ErrSocketOffline.Error()
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return "the holder did not answer in time"
	case errors.As(err, &offline), errors.Is(err, ErrStorageHolderOffline):
		return "the holder is offline"
	case errors.As(err, &apiError) && apiError.Code == "config_unadmitted":
		return "the store refuses this device's reads: paired with it, or refused there"
	case errors.As(err, &apiError):
		return fmt.Sprintf("the holder refused the read (%d)", apiError.Status)
	}
	var opError *net.OpError
	if errors.As(err, &opError) {
		return "the holder could not be dialed"
	}
	return "the holder's log could not be read"
}

// A listed store's log refused: why, in words naming no id or digest.
type storageJoinRefusedError struct {
	reason string
}

// Reports why the storage join was refused.
func (self *storageJoinRefusedError) Error() string {
	return "storage join: " + self.reason
}

// A refusal for reason.
func storageJoinRefused(reason string) error {
	return &storageJoinRefusedError{reason: reason}
}

// What a listed store's log gave once it verified.
type storageJoinVerified struct {
	genesis       *bridge.Genesis
	genesisSha256 [sha256.Size]byte
	state         *ConfigState
	// the verifier that read it, the caller's own from here on
	log *ConfigLog
	// the pins asked about that the log has, those before what state keeps of it too
	passed []*bridge.AuthPin
}

// Whether pin, one that the reader asked about, is on the log. The state alone keeps the chain since the base before its
// newest, so one from before that, a device's that was away for some days, is known only as the log was read past it.
func (self *storageJoinVerified) holds(pin *bridge.AuthPin) bool {
	return self.state.OnChain(pin) || slices.ContainsFunc(self.passed, func(passed *bridge.AuthPin) bool { return equalConfigAdoptionPin(passed, pin) })
}

// The dial of holder's evs/store a join reads through: a test's (setStorageRemoteDial), or the socket's.
func (self *Sidecar) storageJoinDial(holder *StorageHolder) StorageHolderDial {
	if identity := self.currentIdentity(); identity != nil && holder.SidecarId == identity.SidecarId {
		// the store an export brought back, the one store of its own a device reads as a join would
		return self.dialRestoredStore
	}
	tracker := self.storeTracker()
	tracker.stateLock.Lock()
	dial, _ := tracker.remoteDial.(storageRemoteDial)
	tracker.stateLock.Unlock()
	if dial != nil {
		return dial(holder.clone())
	}
	dialed := holder.clone()
	return func(ctx context.Context, kind protocol.StoreOpenKind) (net.Conn, error) {
		return self.DialStoreHolder(ctx, dialed, kind)
	}
}

// Reads the log entry names on its pre-admission route, under the entry's store_genesis, and verifies it
// (storageJoinVerify).
func (self *Sidecar) storageJoinRead(ctx context.Context, networkId Id, entry *SocketListenerInfo, settings *SidecarStorageSettings, device *SidecarStorageDeviceSettings, pins ...*bridge.AuthPin) (*storageJoinVerified, error) {
	store, storeNetworkId, err := self.storageStateStore()
	if err != nil {
		return nil, err
	}
	if storeNetworkId != networkId {
		return nil, ErrSidecarAnchorMismatch
	}
	client, closeClient, err := self.storageJoinLogClient(entry, settings, device)
	if err != nil {
		return nil, err
	}
	defer closeClient()
	gives := func(state *ConfigState, holderId Id) bool {
		identity := self.currentIdentity()
		return identity != nil && storageGivesStoreTo(state, holderId, identity.SidecarId, self.clock.Now())
	}
	return storageJoinVerify(ctx, self.storageJoinLogSettings(), networkId, entry, store, func(ctx context.Context, after uint64) (*ConfigProjectionBlobPage, error) {
		return client.readConfigProjectionBlobs(ctx, after, store)
	}, gives, device, append(self.storageJoinPins(entry), pins...))
}

// The pins that this device holds the log of the store entry names to: where it read its own log to, and where its last use
// of that store ended.
func (self *Sidecar) storageJoinPins(entry *SocketListenerInfo) []*bridge.AuthPin {
	pins := []*bridge.AuthPin{}
	if state, err := self.verifiedConfigState(); err == nil {
		pins = append(pins, state.Pin())
	}
	holderId := entry.SidecarId
	ref := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holderId, GenesisSha256: slices.Clone(entry.StoreGenesis)}
	switch entry.AppMode {
	case SocketStoreAppModeIsland:
		ref.Mode = StorageModeIsland
	case storageJoinAppModeHosted:
		ref.Mode, ref.HolderId = StorageModeHosted, nil
	}
	// one that doesn't read refuses the store where it is judged
	if anchor, err := self.storageLogAnchor(ref); err == nil && anchor != nil && anchor.Head != nil {
		pins = append(pins, anchor.Head)
	}
	return pins
}

// The log routes of the store entry names, dialed under its store_genesis, and what ends their connections.
func (self *Sidecar) storageJoinLogClient(entry *SocketListenerInfo, settings *SidecarStorageSettings, device *SidecarStorageDeviceSettings) (*StorageLogClient, func(), error) {
	holder := &StorageHolder{SidecarId: entry.SidecarId, Mark: SocketStoreAppModeNetwork, StoreGenesis: slices.Clone(entry.StoreGenesis)}
	if entry.AppMode == SocketStoreAppModeIsland {
		holder.Mark = SocketStoreAppModeIsland
	}
	if err := holder.check(); err != nil {
		return nil, nil, storageJoinRefused("the listing names no store")
	}
	transport, err := NewStorageTransport(&StorageTransportArgs{Dial: self.storageJoinDial(holder), Settings: settings})
	if err != nil {
		return nil, nil, err
	}
	clientSettings := DefaultStorageLogClientSettings()
	clientSettings.Clock = self.clock
	clientSettings.ReplyMaxByteCount = device.JoinReadPageByteCount
	return NewStorageLogClient(StorageServiceUrl, transport, clientSettings), func() {
		if closer, ok := transport.(interface{ CloseIdleConnections() }); ok {
			closer.CloseIdleConnections()
		}
	}, nil
}

// The settings a listed store's log is verified under: this device's follower's, which its own log's reader runs, else
// the defaults.
func (self *Sidecar) storageJoinLogSettings() *ConfigLogSettings {
	if follower := self.ConfigFollower(); follower != nil {
		return follower.logSettings()
	}
	settings := ConfigLogSettingsWithSpendCheck(nil)
	settings.Log = self.log
	return settings
}

// A test's list in place of the socket's; nil lists the socket again.
func (self *Sidecar) setStorageJoinList(list func(ctx context.Context) (*SocketListeners, error)) {
	join := self.storageJoin()
	join.stateLock.Lock()
	defer join.stateLock.Unlock()
	join.list = list
}

// Whether a test's list stands in place of the socket's.
func (self *Sidecar) storageJoinListSet() bool {
	join := self.storageJoin()
	join.stateLock.Lock()
	defer join.stateLock.Unlock()
	return join.list != nil
}
