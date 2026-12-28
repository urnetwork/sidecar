// Where a network's content lives, as this device sees it (§5.4's SidecarStorageState and storage event; owner decision
// 816; D-CORE-21): one state, assembled afresh from the sources registered on the Sidecar, each filling its own fields,
// so the service, engine, cache, queue, dialer, quota and cloud tracks add a source and never edit this file.
//
//	StorageStatus          the state now: the mode and holder this file derives (StorageMode, storage_limits.go), then
//	                       each source in the order it registered
//	RegisterStorageStatusSource
//	                       a source; the answer removes it. A source runs with no Sidecar lock held and must not block
//	StorageChanged         a source's fields changed: the state is assembled again and, where it differs from the last
//	                       one raised, a storage event carries it. A change of Queued alone, the quiet sync status,
//	                       raises at most one event a Storage.Device.StatusEventInterval, on the Sidecar's clock; any
//	                       other change raises one at once, carrying the newest count too, and takes the place of one
//	                       waiting. Calls in a burst coalesce: the event carries the state as it is when it is raised
//
// Every leg links this file: the sidecar_http leg runs no store, and its state reads hosted or the last mode
// storage.state kept.

package sidecar

import (
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Why the write queue's changes (§11.11) wait although the holder is there: one cause for all of them, since they go in the order made.
type EvsQueueWaits string

const (
	// Nothing waits, the holder is away (HolderReachable says so), or the cause has no name of its own.
	EvsQueueWaitsNone EvsQueueWaits = ""
	// The network's storage or the holder's disk is full.
	EvsQueueWaitsFull EvsQueueWaits = "storage_full"
	// This device is locked.
	EvsQueueWaitsLocked EvsQueueWaits = "locked"
)

// Where a join stands (StorageJoinPage.Stage).
type StorageJoinPageStage string

// Where a network's content lives, as this device sees it (owner decision 816), which §18.5's Storage().Status() also
// answers. Exactly §5.4's.
type SidecarStorageState struct {
	// hosted (a compute plan, Team); network: a store indexer holds the network store; island: Community or Pro with no
	// store indexer, this device holding its own.
	Mode string
	// The plan isn't known yet: api has answered nothing here and no earlier mode is kept. Mode is hosted then, as the
	// device's rules read it, and nobody is shown that (ShownMode).
	ModeUnknown bool
	// network: the store indexer's config device name; island: this device's; hosted: "".
	Holder string
	// The holder's sidecar_id; nil when hosted.
	HolderId *Id
	// This device holds the current store.
	HolderThis bool
	// The holder is the network's indexer enclave (DESIGN-COMPUTE.md §11.10).
	HolderEnclave bool
	// An enclave holder's provider, which the storage screen names; else "".
	HolderProvider string
	// A provider enclave holder stopped for its compute balance: its 72-hour grace's end, when the adapter deletes its
	// volume; never a cloud VM's, which its own cloud bills; else zero.
	HolderEnd time.Time
	// gcp | aws: the holder is a VM in the person's own cloud account, made by the apps' cloud wizard (owner decision
	// 817); else "".
	HolderCloud string
	// That GCP project or AWS account, which the storage screen names.
	HolderAccount string
	// "": none; chosen (30 days), change (90 days to move Pro stores) or lapse (90 days with mail), the hosted
	// store read-only meanwhile; paying restores all (§20.7).
	GraceKind string
	// Why a lapse began, for the apps to name (DESIGN-UI.md's ST14): payment_failed, on the device of an Owner or of a
	// Billing admin alone, as api gives it (§20.7); "" for every other reason, one not known and every other device.
	GraceReason string
	// When the hosted copies are deleted; else zero.
	GraceEnd time.Time
	// The next warning: 7 and 1 days before a chosen downgrade's end, 30, 7 and 1 for a lapse or plan change; else zero.
	GraceWarning time.Time
	// A browser holds this island, which the browser may clear (§18.8).
	Clearable bool
	// A phone's island rides its iCloud or Google backup, sealed objects only (OsBackup).
	Backup bool
	// The member's recovery binding stands, so a restored island opens with the code.
	BackupRecovery bool
	// The current store's bytes, as its holder last reported them.
	StoreBytes int64
	// The holder's cap; 0: none, the store unbounded.
	CapBytes int64
	// The holder's disk, or an enclave's volume, as the holder last reported it.
	DiskBytes int64
	// Its free space then.
	FreeBytes int64
	// The holder is at its cap, refusing pushes that add payload (§20.7's list): on the holder by its own count, on
	// another device while the holder refuses its waiting changes so (evs_queue_deliver.go).
	Full bool
	// This device's cache of a Community store another device holds (§11.11).
	CacheBytes int64
	// 0: unbounded.
	CacheCapBytes int64
	// Pushes in the write queue, not yet delivered to the holder (§11.11): the quiet sync status, never the migration
	// bar.
	Queued int
	// Why they wait although the holder is there: the storage is full, or this device is locked.
	QueueWaits EvsQueueWaits
	// Changes made here while the holder was away that didn't land, because the file changed there too or the store refused
	// them for good, and that the person hasn't decided on yet (storage_conflicts.go).
	Conflicts int
	// Changes this device made for a store that left it, which the store in use, an island or the network's, does not
	// hold, and those an import set aside: they stay on it, to read and to export (storage_left.go).
	Left int
	// The network's store is the island this device began once a store left it, named the network's in place, so what
	// waited for that store is on its way here as on the island (storage_leave.go).
	takesLeft bool
	// Files and deposits this device queued that the holder refused for good, or that never got an answer, in the last
	// QueueOutcomeKeep: nobody waited for them any more, and this device sends none of them again. A file that a later
	// change on this device saved is none of them any more. Then the newest's repo by
	// the name it has here, "" for none known, its path, "" for a deposit, and its code, an evs refusal's or EVS_QUEUE_*.
	Refused     int
	RefusedRepo string
	RefusedPath string
	RefusedCode string
	// A repo whose branches come over from a store that left this device, which its other changes wait for, by the name
	// it has here, and how that goes: one of the StorageMoving values below; "" for none.
	MovingRepo string
	MovingWait string
	// Why the store this device holds did not open, one of the StorageNotOpen values below; "" while it is open and for a
	// store another device holds.
	NotOpen string
	// The holder answered within Storage.HolderRetryInterval.
	HolderReachable bool
	// This device's store was restored from an export and is still locked (storage_recover_alone.go), which nobody
	// starts a network in.
	HolderRestored bool
	// The holder neither answered nor failed a dial since this device started, so that it does not read reachable says
	// nothing of it yet.
	HolderUnasked bool
	// Local content outside the current store, which the migration bar shows; 0: no bar.
	MigrationBytes int64
	// Migrations listed (5.8's storage.migrations), the bar's count.
	Migrations int
	// The newest's state: "": none; pending, running, paused, clash (waiting on a person's choice), done or failed (its
	// STORAGE_ or EVS_ code in storage.migrations).
	Migration string
	// island: devices paired with it for reach alone (5.8's storage.pairings; §7.9's pairing); 0 on Pro, Team and a
	// network store, whose designation retires them.
	Paired int
	// A pairing waits for the person to compare its safety number on both devices.
	PairingPending bool
	// This device is changing over from the store it used to its network's and reaches neither until that ends, so its
	// reads and saves fail meanwhile (StorageFailure). A page words that as the storage moving, never as a lost connection.
	Switching bool
	// Within Switching: it has gone on for Storage.Device.SwitchingWaitsAfter and the holder doesn't answer, so it goes on
	// once Holder is online.
	SwitchingWaits bool
	// Within Switching: the store this device leaves still has to answer the last upload.
	FinishingWrites bool
	// What the network stores with our servers, and what its plan includes of it without credit; 0 where nothing of it lies
	// there and for not known.
	HostedBytes   int64
	IncludedBytes int64
	// The plan includes storage with our servers, and this network's is still on its own devices.
	CanMoveToHosted bool
	// Our servers hold the network's storage, and its plan lets the person bring it home (storage_home.go).
	CanMoveHome bool
	// What becomes of the files that our servers hold of a plan that ended, nil for none.
	PlanEnd *QuotaPlanEnd
	// Counts on with each change of a move to our servers that no other field shows, so that a page that shows the move
	// reads it again.
	MoveVersion int64
	// Why this device goes on with a storage of its own beside its network's, or apart from where that goes on, one of
	// StorageApart's, "" where it doesn't.
	Apart string
	// With StorageApartSomeLeft: the names of the repositories that didn't all come in, one a line, an empty one for a
	// repository without a name here, and how many more there are. A string, since states are compared.
	ApartRepos     string
	ApartMoreCount int64
	// What this device holds of the network's files and couldn't bring to the full copy that took the lost holder's place, by
	// repository, empty for nothing. It is on this device alone, and tried again until the storage has it
	// (storage_take_part.go).
	BringLeft []*StorageLeftOut
	// The device that our servers have as the one with the network's storage, where they refused by it and this device's log
	// doesn't name it, the zero id for none: its own name, "" for one without, and since when it is in the network, 0 where that
	// isn't known. If it is lost too the person says so (StorageCopiesActHolderLost), and what was refused goes again.
	OtherHolderId      Id
	OtherHolderName    string
	OtherHolderSinceMs int64
	// The store an export brought back beside the one in use, one of the StorageRestored values below, and when its
	// export was taken; "" and the zero time for none, and once it is the store in use (storage_restore.go).
	Restored       string
	RestoredExport time.Time
	// When the newest export was taken that brought a repo of the store in use back to an older history than this device
	// had read, the zero time for none; with it how many files' later versions and undelivered changes this device keeps
	// aside, which Left counts too, and how many it knew of and does not hold (evs_imported_aside.go).
	ImportExport time.Time
	ImportKept   int
	ImportUnkept int
	// Where bringing this device's own storage into its network's stands (storage_join_page.go), "" where it has none of
	// its own.
	JoinStage StorageJoinPageStage
	// What holds the network's storage meanwhile, as StorageJoinPage names it, and whether the page is to open by itself:
	// the person can answer now, and nobody opened it on this device since that storage was found.
	JoinHolder     string
	JoinHolderKind string
	JoinOpens      bool
	// something of this device's stayed in its own storage at the join's end
	JoinStays bool
	// The network keeps its own storage, so a person may have further devices keep full copies of it, and how many do.
	CopiesOffered bool
	Copies        int
	// this device has a full copy with something that the storage doesn't have. Its page is then this person's too, though they
	// are no Owner any more: only they can delete it
	CopyStays bool
}

// How many objects of one kind and one repository didn't read and were left out, or are still on one device alone
// (SidecarStorageState.BringLeft).
type StorageLeftOut struct {
	Kind string `json:"kind"`
	// nil where the object belongs to none, or to several
	RepoId *Id `json:"repo_id,omitempty"`
	// the repository's name, as far as this device knows it
	Name  string `json:"name,omitempty"`
	Count int64  `json:"count"`
}

// The values of SidecarStorageState.Apart, on every leg. The person is told each, for the network's files aren't here and
// what is saved here isn't there. Nothing is lost by any of them, and the device works as before, but for one that is signed
// out.
const (
	// What this device holds can't move to the network's storage yet.
	StorageApartKeeps = "keeps_own"
	// It holds nothing, or that isn't known, and can't join the network's storage yet: a person would have to compare a
	// number first, which no page offers (Sidecar.ConfirmStoreJoin).
	StorageApartOutside = "outside"
	// It has the network's storage, and it is out of the network. It can't hear whether a full copy took its place, and what was
	// saved only here isn't there if one did: it stays on this device, which can export it.
	StorageApartSignedOut = "signed_out"
	// The network's storage goes on at another device, with a log that ends before what this one read of it. This one stays with
	// what it has, and goes over only as a new device: once it is signed out and in again.
	StorageApartFurther = "further"
	// It uses the network's storage, and some of what was saved only here couldn't be brought into that. It stays on this device,
	// and ApartRepos names the repositories.
	StorageApartSomeLeft = "some_left"
)

// The most repositories that ApartRepos names.
const storageNotBroughtNamed = 8

// Has the state say that some of what was saved only here couldn't be brought into the network's storage: of the repositories
// with these names, each once, "" for one without a name here. Nothing for none, and where Apart says something else already.
func (self *SidecarStorageState) tellNotBrought(repoNames []string) {
	if len(repoNames) == 0 || self.Apart != "" {
		return
	}
	named := []string{}
	for _, name := range repoNames[:min(len(repoNames), storageNotBroughtNamed)] {
		named = append(named, strings.Join(strings.Fields(name), " "))
	}
	self.Apart, self.ApartRepos, self.ApartMoreCount = StorageApartSomeLeft, strings.Join(named, "\n"), int64(len(repoNames)-len(named))
}

// What the store an export brought back waits for, on every leg.
const (
	// Its restore stopped part way: importing the same export again goes on.
	StorageRestoredUnfinished = "unfinished"
	// The person's 12 words.
	StorageRestoredWords = "words"
	// Its log's admission of this device, which the words asked for: Recovery's window in a personal network.
	StorageRestoredWindow = "window"
)

// How the branches of MovingRepo come over, on every leg. All but the first tell of the last try, and each is tried again.
const (
	// The first try goes on.
	StorageMovingNow = "moving"
	// git said nothing new for too long and was ended; the next try gives it twice as long.
	StorageMovingSlow = "slow"
	// This device's disk is full.
	StorageMovingDiskFull = "disk_full"
	// Another failure.
	StorageMovingAgain = "again"
)

// Why a held store did not open, on every leg. It is tried again each Storage.Device.OpenRetryInterval.
const (
	// This device's disk is full.
	StorageNotOpenDiskFull = "disk_full"
	// Another failure.
	StorageNotOpenAgain = "again"
)

// The kinds QuotaLimits.GraceKind holds, on every leg (§20.7).
const (
	StorageGraceKindLapse  = "lapse"
	StorageGraceKindChosen = "chosen"
	StorageGraceKindChange = "change"
)

// The one reason a grace names (GraceReason): the market said a payment failed.
const StorageGraceReasonPaymentFailed = "payment_failed"

// §5.4's modes.
const (
	StorageModeHosted  StorageMode = "hosted"
	StorageModeNetwork StorageMode = "network"
	StorageModeIsland  StorageMode = "island"
)

// Where a network's content lives: hosted, network or island (§5.4's SidecarStorageState.Mode).
type StorageMode string

// A copy, nil for nil.
func (self *SidecarStorageState) clone() *SidecarStorageState {
	if self == nil {
		return nil
	}
	state := *self
	if self.HolderId != nil {
		holderId := *self.HolderId
		state.HolderId = &holderId
	}
	// an entry never changes
	state.BringLeft = slices.Clone(self.BringLeft)
	return &state
}

// Whether two states read the same, what the queue counts (Queued, Left, Refused) aside.
func storageStatesEqualButQueued(a *SidecarStorageState, b *SidecarStorageState) bool {
	if a == nil || b == nil {
		return a == b
	}
	left, right := *a, *b
	left.Queued, right.Queued, left.Left, right.Left, left.Refused, right.Refused = 0, 0, 0, 0, 0, 0
	left.RefusedRepo, right.RefusedRepo, left.RefusedPath, right.RefusedPath, left.RefusedCode, right.RefusedCode = "", "", "", "", "", ""
	left.MovingRepo, right.MovingRepo, left.MovingWait, right.MovingWait = "", "", "", ""
	if (left.HolderId == nil) != (right.HolderId == nil) || (left.HolderId != nil && *left.HolderId != *right.HolderId) {
		return false
	}
	left.HolderId, right.HolderId = nil, nil
	// not ==, for BringLeft
	return reflect.DeepEqual(left, right)
}

// The mode as a page or a command shows it: "" while the plan isn't known, or a free network would read that it has a hosted
// copy.
func (self *SidecarStorageState) ShownMode() string {
	if self.ModeUnknown {
		return ""
	}
	return self.Mode
}

// Whether two states read the same.
func storageStatesEqual(a *SidecarStorageState, b *SidecarStorageState) bool {
	return a != nil && b != nil && a.Queued == b.Queued && a.Left == b.Left && a.Refused == b.Refused && a.RefusedRepo == b.RefusedRepo &&
		a.RefusedPath == b.RefusedPath && a.RefusedCode == b.RefusedCode && a.MovingRepo == b.MovingRepo && a.MovingWait == b.MovingWait && storageStatesEqualButQueued(a, b)
}

// Fills the fields its track owns into state, which the mode and holder already hold. With no I/O and no Sidecar
// lock held; it must not block or call StorageChanged.
type StorageStatusSource func(state *SidecarStorageState)

// One registered source.
type storageStatusSourceEntry struct {
	id     uint64
	name   string
	source StorageStatusSource
}

// The device half's state: the sources, the last event's state, and the queue-only event waiting.
type sidecarStorageDevice struct {
	stateLock sync.Mutex
	nextId    uint64
	sources   []*storageStatusSourceEntry
	// the state the last storage event carried, nil before the first
	raised *SidecarStorageState
	// when it was raised
	raisedAt time.Time
	// stops the queue-only event waiting; nil while none waits
	stopWaiting func() bool

	limits storageLimitsCache
	record storageStateCache
	// serializes storage.state's writes, outside stateLock
	recordLock sync.Mutex
	// the network the store components were last told is open, and the sidecar_id they were told this device has since;
	// the run loop's alone
	openedFor    *Id
	identifiedAs *Id
	// a test's app stands in for a phone on a build that is none (storage_phone_testhooks.go)
	phoneHost bool
	// Island pairing's engine for the open network, typed in storage_pair.go on the legs that have it.
	pairingLock       sync.Mutex
	pairingJournal    sync.Mutex
	pairingStatusOnce sync.Once
	pairing           any
	// The runner of a move to a Team's storage, typed in storage_move_run.go on the legs that have it, and whether the
	// host said that its connection costs by the byte.
	movesLock   sync.Mutex
	moves       any
	moveVersion atomic.Int64
	metered     *bool
	// the repos that our servers deleted after a plan's end (evs_repo_ended.go)
	ended evsEndedRepos
}

// Adds source under name, a track's own ("service", "cache", "queue", ...), after the ones already there; the answer
// removes it. Each change of what it fills is the source's to announce with StorageChanged.
func (self *Sidecar) RegisterStorageStatusSource(name string, source StorageStatusSource) func() {
	if source == nil {
		return func() {}
	}
	device := &self.storage
	device.stateLock.Lock()
	device.nextId += 1
	id := device.nextId
	device.sources = append(device.sources, &storageStatusSourceEntry{id: id, name: name, source: source})
	device.stateLock.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			device.stateLock.Lock()
			device.sources = slices.DeleteFunc(device.sources, func(entry *storageStatusSourceEntry) bool {
				return entry.id == id
			})
			device.stateLock.Unlock()
			self.StorageChanged()
		})
	}
}

// The change of stores the Sidecar is in, into a state that every source has filled, since it reads whether the holder
// answers: storage_join_transition.go's, nil on the legs that join no store.
var fillStorageSwitching func(self *Sidecar, state *SidecarStorageState)

// The network's storage as this device sees it now (§5.4): the mode and holder, then each source's fields, then the
// change of stores under way.
func (self *Sidecar) StorageStatus() *SidecarStorageState {
	state := self.storageBaseState()
	state.MoveVersion = self.storage.moveVersion.Load()
	if limits, known := self.StorageLimits(); known {
		state.readHosted(limits)
	}
	self.storage.stateLock.Lock()
	sources := slices.Clone(self.storage.sources)
	self.storage.stateLock.Unlock()
	for _, entry := range sources {
		entry.source(state)
	}
	if state.Full && state.HolderThis && state.Holder == "" && state.HolderId != nil {
		// the mode of a device's own store has no name for it, and "Storage full on" says one
		state.Holder = self.deviceNames()[*state.HolderId]
	}
	if fillStorageSwitching != nil {
		fillStorageSwitching(self, state)
	}
	if state.HolderId != nil && !state.HolderThis && !state.HolderReachable && storageStatusHolderAsked != nil {
		state.HolderUnasked = !storageStatusHolderAsked(self, *state.HolderId)
	}
	return state
}

// The other device whose network store this device's clients use, nil where they use none or this device's own, whose
// holding storageJoinHolder judges (storage_join.go). Nil in a build that joins no store.
var storageStatusHolderInUse func(sidecar *Sidecar) *Id

// Whether this device knows how holderId, which holds its network's store, stands: false from a start until the holder
// answered, or a first dial of it failed, for which HolderReachable alone reads as a holder that is away
// (storage_holder_asked.go). Nil in a build that dials no store.
var storageStatusHolderAsked func(sidecar *Sidecar, holderId Id) bool

// The mode and holder this device derives (StorageMode), and the backup switch storage.state keeps. A device the store's
// log names next holds the store once a person moved it there: until then the holder told is the one in use.
func (self *Sidecar) storageBaseState() *SidecarStorageState {
	mode, holderId, holderName := self.knownStorageModeAndHolder()
	if mode == "" {
		return &SidecarStorageState{Mode: string(StorageModeHosted), ModeUnknown: true}
	}
	if mode == StorageModeNetwork && holderId != nil && storageStatusHolderInUse != nil {
		if inUseId := storageStatusHolderInUse(self); inUseId != nil && *inUseId != *holderId {
			holderId, holderName = inUseId, ""
		}
	}
	state := &SidecarStorageState{Mode: string(mode)}
	if mode == StorageModeHosted {
		return state
	}
	if holderId != nil {
		id := *holderId
		state.HolderId = &id
		if identity := self.currentIdentity(); identity != nil && identity.SidecarId == id {
			state.HolderThis = true
		}
	}
	state.Holder = holderName
	if holderId != nil {
		if name := self.storageHolderName(*holderId); name != "" {
			state.Holder = name
		}
	}
	if record, err := self.storageStateRecord(); err == nil {
		state.CacheCapBytes = record.cacheByteCount(self.storageSettings())
		state.Restored, state.RestoredExport = record.restoredStatus()
		kept := record.StoreInUse
		state.takesLeft = state.HolderThis && mode == StorageModeNetwork && kept != nil && kept.Mode == mode && record.beganOwnStore(kept.GenesisSha256)
	}
	// a phone or a browser holds a network store only as its own island on the way to another device
	ownIsland := mode == StorageModeIsland || mode == StorageModeNetwork && state.HolderThis
	if ownIsland && self.storagePhone() {
		state.Backup = self.storageBackupOn()
		state.BackupRecovery = state.HolderThis && self.recoveryCodeBound()
	}
	if ownIsland && sidecarSettingsLeg == sidecarLegWorker {
		state.Clearable = true
	}
	return state
}

// The device name the network's config gives the holder, "" while this device does not hold the config's head. The mode
// names a holder by its id alone, since a route is chosen while the config is still read.
func (self *Sidecar) storageHolderConfigName(holderId Id) string {
	if authority, ok := self.authority().(SidecarClientNameAuthority); ok {
		return authority.ClientNames()[holderId]
	}
	return ""
}

// The name of the store's holder as a person reads it. A config head is read through the holder, so a device that starts
// while its holder is away holds none, and its person must still read which device to turn on (§11.11's offline row):
// the name the config last gave is kept in storage.state and answered until a head is held. "" where neither has one.
func (self *Sidecar) storageHolderName(holderId Id) string {
	name := self.storageHolderConfigName(holderId)
	record, err := self.storageStateRecord()
	if err != nil {
		return name
	}
	kept := record.NamedHolder
	if name == "" {
		if kept != nil && kept.SidecarId == holderId {
			return kept.Name
		}
		return ""
	}
	if named := (storageStateHolderName{SidecarId: holderId, Name: name}); kept == nil || *kept != named {
		if err := self.updateStorageStateRecord(func(record *StorageStateRecord) { record.NamedHolder = &named }); err != nil {
			self.log.Warningf("[storage]the holder's name was not kept: %s", err)
		}
	}
	return name
}

// Whether this host is a phone, whose island may go into its OS backup.
func (self *Sidecar) storagePhone() bool {
	self.storage.stateLock.Lock()
	defer self.storage.stateLock.Unlock()
	return sidecarPhoneLeg || self.storage.phoneHost
}

// The interval a queue-only event waits out.
func (self *Sidecar) storageStatusEventInterval() time.Duration {
	if storage := self.settings.Storage; storage != nil && storage.Device != nil && 0 < storage.Device.StatusEventInterval {
		return storage.Device.StatusEventInterval
	}
	return DefaultSidecarStorageSettings().Device.StatusEventInterval
}

// A source's fields changed (see the file's comment): raises a storage event now, later for a change of Queued alone,
// or not at all when nothing a person sees moved.
func (self *Sidecar) StorageChanged() {
	state := self.StorageStatus()
	now := self.clock.Now()
	interval := self.storageStatusEventInterval()
	device := &self.storage
	raise := false
	func() {
		device.stateLock.Lock()
		defer device.stateLock.Unlock()
		switch {
		case storageStatesEqual(device.raised, state):
			// nothing moved
		case device.raised != nil && storageStatesEqualButQueued(device.raised, state) && now.Sub(device.raisedAt) < interval:
			// the queue count alone: one event at the interval's end, carrying the count as it is then
			if device.stopWaiting == nil {
				device.stopWaiting = self.clock.AfterFunc(interval-now.Sub(device.raisedAt), self.storageWaitedOut)
			}
		default:
			raise = true
			self.storageRaisedWithLock(state, now)
		}
	}()
	if raise {
		self.emitEvent(SidecarEvent{Kind: SidecarEventStorage, Storage: state.clone()})
	}
}

// Raises a storage event though the state may be the one raised last: a restored store's lock-down is none of its fields,
// and a page that shows the restore, the app's host and `ur daemon`'s listeners read it again at the event.
func (self *Sidecar) tellStorageAloneEnded() {
	state := self.StorageStatus()
	func() {
		self.storage.stateLock.Lock()
		defer self.storage.stateLock.Unlock()
		self.storageRaisedWithLock(state, self.clock.Now())
	}()
	self.emitEvent(SidecarEvent{Kind: SidecarEventStorage, Storage: state.clone()})
}

// A storage job ended: raises the state whatever was raised before it. The record says how a job ended a moment before the
// job is over, so whoever read the listing between the two waits for this, and no field of the state moves any more. The
// moves of a job on the holder of a store that this device follows are raised so too (storage_follow.go).
func (self *Sidecar) storageJobEnded() {
	state := self.StorageStatus()
	func() {
		self.storage.stateLock.Lock()
		defer self.storage.stateLock.Unlock()
		self.storageRaisedWithLock(state, self.clock.Now())
	}()
	self.emitEvent(SidecarEvent{Kind: SidecarEventStorage, Storage: state.clone()})
}

// Notes state as raised at now and drops the queue-only event waiting, which state's count overtakes.
func (self *Sidecar) storageRaisedWithLock(state *SidecarStorageState, now time.Time) {
	device := &self.storage
	device.raised = state.clone()
	device.raisedAt = now
	if device.stopWaiting != nil {
		device.stopWaiting()
		device.stopWaiting = nil
	}
}

// The queue-only event's interval ended: raises the state as it is now, unless an event raised meanwhile carried it.
func (self *Sidecar) storageWaitedOut() {
	state := self.StorageStatus()
	device := &self.storage
	raise := false
	func() {
		device.stateLock.Lock()
		defer device.stateLock.Unlock()
		if device.stopWaiting == nil {
			// an event raised meanwhile took its place
			return
		}
		device.stopWaiting = nil
		if storageStatesEqual(device.raised, state) {
			return
		}
		raise = true
		self.storageRaisedWithLock(state, self.clock.Now())
	}()
	if raise {
		self.emitEvent(SidecarEvent{Kind: SidecarEventStorage, Storage: state.clone()})
	}
}
