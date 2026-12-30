//go:build !ios_extension && !sidecar_http

// The one runner of every move of a network's storage (owner decision 1593): to a Team's hosted storage (owner decision
// 1322), and home from our servers or to another device of the person's (storage_home.go), on the device that does it, a
// phone among them. The person says yes once. From then on the runner moves what may move, says what it waits for, and
// goes on by itself. A move to our servers:
//
//	log        the network's log and settings go to our servers, before anything is paid
//	pay        they are there; the files stay on this device until our servers say that the Team is paid
//	files      every repo after the other
//	cleaning   everything is there, and what this device kept goes
//
// The move itself and its record are the engine's (StorageTeamMover), each step of it standing in the record, so an end
// at any instruction is a cut that the next run goes on from. What the runner adds is when it runs:
//
//   - On a phone only while the app is in front, since a phone's process gets no time and no answer otherwise. As the app
//     leaves, the run's context ends, and as it comes back the move goes on, without a new yes.
//   - Over a connection that costs by the byte only once the person allowed it for this move.
//   - Not while this device's disk is full, our servers don't answer, or the credit doesn't cover the files; it tries
//     again after a while and says which it is.
//
// A repo that the engine has closed on this device for its last round is no part of that (owner decision 1396): the run
// goes on over every connection, and after a pause and a failure too, until the repo is open with our servers or here
// again (storageMoveDoor).
//
// One runner for each Sidecar, in an app's process and in ur daemon alike. Only a person's confirmed act starts,
// pauses or resumes a move.

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Where a move to a Team's storage is (SidecarMigration.Stage), "" for every other migration. The engine writes it.
type StorageMoveStage string

const (
	// The log and the settings move.
	StorageMoveStageLog StorageMoveStage = "log"
	// They have moved, and the files wait for the payment.
	StorageMoveStagePay StorageMoveStage = "pay"
	// The files move, one repo after the other.
	StorageMoveStageFiles StorageMoveStage = "files"
	// The person's second device alone (owner decision 1339): it asks for the person's own yes, before which nothing of it
	// is entered (owner decision 1357); it waits for the first one's storage to be there, then its files move as files; it
	// changes over while new writes wait; and its sessions, agents and mail are brought together with what is there.
	StorageMoveStageAsk      StorageMoveStage = "ask"
	StorageMoveStageWait     StorageMoveStage = "wait"
	StorageMoveStageSwitch   StorageMoveStage = "switch"
	StorageMoveStageTogether StorageMoveStage = "together"
	// Every repo is with our servers, and what this device kept of them goes, which may take days.
	StorageMoveStageCleaning StorageMoveStage = "cleaning"
)

// A stage before the files as the daemon, the sdk and our servers name it (DaemonStorageMigration.LogStep).
const (
	// What would move, before the person's yes. Nothing records it.
	StorageMoveOffer   = "offer"
	StorageMoveAccount = "account"
	StorageMoveUnpaid  = "unpaid"
)

// The stage's name there, "" once the files move and for every other migration.
func (self StorageMoveStage) LogStep() string {
	switch self {
	case StorageMoveStageLog:
		return StorageMoveAccount
	case StorageMoveStagePay:
		return StorageMoveUnpaid
	}
	return ""
}

// What a move waits for. It goes on by itself once that is there.
type StorageMoveWait string

const (
	StorageMoveWaitNone StorageMoveWait = ""
	// The device that does the moving is away. A runner never says it of itself; our servers' answer does.
	StorageMoveWaitDevice StorageMoveWait = "device"
	// No connection to our servers.
	StorageMoveWaitConnection StorageMoveWait = "connection"
	// A connection that costs nothing by the byte, or the person's yes to this one.
	StorageMoveWaitUnmetered StorageMoveWait = "unmetered"
	// This device's disk is full.
	StorageMoveWaitRoom StorageMoveWait = "room"
	// Our servers don't take it now.
	StorageMoveWaitServer StorageMoveWait = "server"
	// The network's credit doesn't cover the files.
	StorageMoveWaitCredit StorageMoveWait = "credit"
	// The plan that keeps the files, which ended while they moved.
	StorageMoveWaitPayment StorageMoveWait = "payment"
	// Another admin's signature under what this device signed.
	StorageMoveWaitApproval StorageMoveWait = "approval"
	// The end of the sessions that run on this device.
	StorageMoveWaitSession StorageMoveWait = "session"
	// The person's answer about a device that was removed here and still stands in the network's list
	// (StorageMoves.AnswerRemovedDevice).
	StorageMoveWaitRemovedDevice StorageMoveWait = "removed_device"
	// The person's yes to the one restart of the enclave that the storage goes into, on a device with its cloud.
	StorageMoveWaitEnclaveRestart StorageMoveWait = "enclave_restart"
)

// Why a move to a Team's storage can't be made from this device now (StorageTeamLook.Blocked).
const (
	// Another device holds the storage, and moves it.
	StorageMoveBlockedDevice = "device"
	// Only an Owner's device may.
	StorageMoveBlockedOwner = "owner"
	// A device runs a version that can't follow the move.
	StorageMoveBlockedUpdate = "update"
	// A device that isn't even paired stands in nobody's log, and would lose its AI.
	StorageMoveBlockedLetIn = "let_in"
	// No space here for the second copy of the largest repo.
	StorageMoveBlockedRoom = "room"
	// Another migration isn't finished.
	StorageMoveBlockedBusy       = "busy"
	StorageMoveBlockedConnection = "connection"
	StorageMoveBlockedServer     = "server"
	// Our servers can't take this log over.
	StorageMoveBlockedRefused = "refused"
)

var (
	// Our servers didn't answer the engine, or were busy. Everything stands as the record says, and the runner tries
	// again. It wraps the cause.
	ErrStorageMoveAway = errors.New("storage: our servers did not take a step of the move")
	// The move waits for another admin's signature.
	ErrStorageMoveApproval = errors.New("storage: another admin has to approve the move")
	// The plan that keeps the files ended while they moved. The repo at hand is finished first.
	ErrStorageMoveUnpaid = errors.New("storage: the plan that keeps the files isn't paid")
)

// This device changes over once no session runs on it.
type StorageMoveSessionError struct {
	// The first of them, and how many there are.
	Name  string
	Count int
}

// See error.
func (self *StorageMoveSessionError) Error() string {
	return "storage: a session still runs on this device"
}

// A device that was removed on this device still stands in the network's list: the person says whether it goes there too.
type StorageMoveRemovedDeviceError struct {
	ClientId Id
	Name     string
}

// See error.
func (self *StorageMoveRemovedDeviceError) Error() string {
	return "storage: a device that was removed here still stands in the network's list"
}

// A device that a move is about beside this one: another that holds a storage (Others), or a paired one that the move
// lets in, with the keys that it had no part in until now (LetIn). The last can't be made a paired device again, so the
// person reads each by its name before the yes.
type StorageTeamDevice struct {
	ClientId Id     `json:"client_id"`
	Name     string `json:"name"`
	Phone    bool   `json:"phone,omitempty"`
	// When it was paired, in unix milliseconds, 0 for not known.
	PairedMillis int64 `json:"paired_ms,omitempty"`
	// Of LetIn alone: the row of the network's log that gets full access.
	SidecarId Id `json:"sidecar_id"`
}

// What would move to a Team's storage, or why it can't.
type StorageTeamLook struct {
	// The id that the move gets when the person agrees.
	MigrationId Id
	Source      StorageStoreRef
	// What the files hold, each repo with its sizes, and how long they should take.
	Repos     []*SidecarMigrationRepo
	ByteCount int64
	Estimate  time.Duration
	// What the plan keeps without credit, 0 for not known, and what the rest costs a month out of the network's credit, 0
	// for nothing or not known. The runner fills both.
	IncludedByteCount int64
	MonthNanoUsd      int64
	// The person's other devices that hold a storage of their own, which follows by itself once each is open (owner
	// decision 1339).
	Others []StorageTeamDevice
	// The paired devices that the yes gives full access, exactly these.
	LetIn []StorageTeamDevice
	// Whose folders stay on this device until their own devices have moved them.
	Stays []*StorageStaysMember
	// Another admin has to sign too.
	NeedsSecond bool
	// The space that is missing here (Blocked room), 0 for not known.
	NeedByteCount int64
	// "" where it can be made, else a StorageMoveBlocked and the device that is about.
	Blocked     string
	BlockedName string
}

// Whether the yes makes this device an admin of what the person's other devices made, which the page says before it.
func (self *StorageTeamLook) JoinsAdmins() bool {
	return slices.ContainsFunc(self.Repos, (*SidecarMigrationRepo).JoinsAdmins)
}

// The move itself, by the engine of the store that this device holds, which owns the record. Each call ends soon after
// ctx does, wherever it is, and can be made again. What a person's act signs (Agree, ApproveSecondStorage,
// AnswerRemovedDevice) is signed under the ctx that it gets, which has their presence check where the log asks
// for one (withStorageMoveCheck).
type StorageTeamMover interface {
	// What this device would move: nil where it holds no storage of the network's own. It writes nothing, and asks our
	// servers whether they would take the log.
	Look(ctx context.Context) (*StorageTeamLook, error)
	// Records the person's yes to look and answers the record, running at StorageMoveStageLog. It moves nothing. It gives full
	// access to look.LetIn as they stand there, each by its client id and the time of its pairing, and to nobody whom it finds
	// by asking again: one that was paired anew since refuses the whole yes. Who is let in is recorded with the yes.
	Agree(ctx context.Context, look *StorageTeamLook, origin SidecarActOrigin) (*SidecarMigration, error)
	// Goes on from the record, which says running, without a new yes: at log until our servers go on with the log and the
	// record says pay; from pay on until every repo has moved, then with the cleaning as far as it gets now, and the
	// record says done. The runner asks at pay only once the files may go.
	//
	// It ends early with an error that says what is missing, everything standing as the record says: ErrStorageMoveAway,
	// ErrStorageMoveApproval, ErrStorageMoveUnpaid, a *SidecarApiError or an error of the connection, or no space on the disk. Any other error
	// ends the move as failed.
	GoOn(ctx context.Context, migrationId Id) error
	// This device's part of a move that was agreed to on another device (owner decision 1339): the record that has to run
	// here, as the log says, running and without a new yes; nil for none. It asks nobody.
	Next(ctx context.Context) (*SidecarMigration, error)
	// The person's yes on this device to bring in what it stores (owner decision 1357), once they read names: the record
	// goes on from StorageMoveStageAsk. ErrStorageMigrationState where it names others by now.
	ApproveSecondStorage(ctx context.Context, migrationId Id, names StorageSecondNames) error
	// The person's answer to a *StorageMoveRemovedDeviceError: the device leaves the network, or stays in it.
	AnswerRemovedDevice(ctx context.Context, migrationId Id, remove bool) error
	// Ends the answer of the session that a *StorageMoveSessionError names, as Stop does in the session. The person can go
	// on in it after the change-over.
	PauseSession(ctx context.Context, migrationId Id) error
	// Calls off a move whose log has not stopped here (SidecarMigration.Cancels), and takes its record away.
	Cancel(ctx context.Context, migrationId Id) error
	// The devices whose storage has still to come, as the log says, this one not among them. It asks nobody.
	Others(ctx context.Context) ([]StorageTeamDevice, error)
}

// Makes a Sidecar's mover: storage_upgrade.go sets it. Nil in ur.io's everyday program, which opens no store. A browser
// whose storage moves runs the page's whole program for that time (the tag sidecar_page_whole), which has the mover.
var newStorageTeamMover func(sidecar *Sidecar) StorageTeamMover

// What the runner knows of a move beside its record.
type StorageMoveView struct {
	WaitsFor StorageMoveWait
	// The device that StorageMoveWaitRemovedDevice is about, or the first session of StorageMoveWaitSession and how many
	// there are.
	WaitsForName  string
	WaitsForCount int
	NeedNanoUsd   int64
	// While it waits: the repo that is closed on this device, "" for none. What is written to it goes out once it is open.
	ClosedName string
	// Our servers said that the files wait for the payment. A plan that is paid already never has it.
	Unpaid bool
	// Its run stands, at a step or at a wait.
	Active bool
}

// Where a migration at stage is before its files, as LogStep, and unpaid only once our servers said so.
func (self StorageMoveView) LogStep(stage StorageMoveStage) string {
	if stage == StorageMoveStagePay && !self.Unpaid {
		return StorageMoveAccount
	}
	return stage.LogStep()
}

// The runner's spacings.
const (
	// Between two tries where something is missing that nothing announces.
	storageMoveRetryInterval = 30 * time.Second
	// Between the first two tries where the other device or the connection is away. It doubles up to
	// storageMoveRetryInterval: a computer that restarts is back within the half minute.
	storageMoveBackInterval = time.Second
	// Between two looks at whether the Team is paid, and at what is left to clean. A page that opens, the app that comes to
	// the front and each answer of the plan's limits ask at once.
	storageMoveSlowInterval = 15 * time.Minute
	// Between two tries where our servers say that the plan is paid and the hosted store still refuses the files for want of
	// the payment, and for how long that counts as news on its way: the store reads the list of the networks that it takes
	// nothing from every 5 s (§20.6).
	storageMovePaidInterval = 5 * time.Second
	storageMovePaidTimeout  = time.Minute
	// Between two reports of a move that goes on.
	storageMoveReportInterval = 15 * time.Second
	// The most that passes between two reports of a move whose run stands, even without news, and from when on a device
	// that isn't heard from counts as away.
	storageMoveHeardInterval = time.Minute
	storageMoveAwayInterval  = 5 * time.Minute
	// How long an answer of our servers is taken for the list of the network's moves: while there is one, and while there is
	// none.
	storageMoveElsewhereInterval      = 10 * time.Second
	storageMoveElsewhereQuietInterval = time.Minute
	// The most that a report or a read of our servers' answer takes.
	storageMoveServedTimeout = 20 * time.Second
)

// One Sidecar's moves to a Team's storage. Safe for concurrent use.
type StorageMoves struct {
	sidecar *Sidecar
	// nil in ur.io's page
	mover StorageTeamMover
	// makes every other move (storage_home.go), nil where no store is held
	homeMover StorageHomeMover
	// Goes on without the device that did the moving (storage_upgrade_without.go), in every program. A *StorageMoveLeftError
	// names what can't be kept, and nothing is given up: it goes on once a yes names all of that in leave. A
	// *StorageMoveHoldersError names the devices that have to be on before it can say what can't be. Signed as the mover's
	// acts are.
	goOnWithout func(ctx context.Context, migrationId Id, leave []Id) error
	// The seams that a test replaces.
	served  func(ctx context.Context) (*StorageServedMoves, error)
	report  func(ctx context.Context, report *StorageMoveReport) error
	inFront func() bool
	metered func() bool

	// serializes the person's acts and the start of a run, outside stateLock
	actLock   sync.Mutex
	stateLock sync.Mutex
	// the move that runs or waits, one at a time: a network has one log
	job *storageMoveJob
	// the moves that the person lets go over a connection that costs
	useMetered map[Id]bool
	// what was looked at, whose id the person's yes names
	look     *StorageTeamLook
	homeLook *StorageHomeLook
	// our servers' last answer for the list, never written to, when they were asked, and whether they are being asked now
	elsewhere      *StorageServedMoves
	elsewhereAt    time.Time
	elsewhereAsked bool
	// this device heard since that the network's storage is on the move (elsewhereOutdated)
	elsewhereOld bool
	// the last question got no answer
	elsewhereMissed bool
	// when our servers' limits were last read again because they took no move
	closedAskedAt time.Time
}

// One move's run.
type storageMoveJob struct {
	migrationId Id
	ctx         context.Context
	cancel      context.CancelFunc
	done        chan struct{}
	// something that it waits for may have changed
	wake chan struct{}
	view StorageMoveView
	// the device or the session that its last step waits for
	waitsForName  string
	waitsForCount int
	// our servers said last that its files wait for the payment
	unpaid bool
	// what the last report said, and when
	reported   StorageMoveReport
	reportedAt time.Time
}

// Says that this build moves a network's storage to our servers.
func init() {
	storageMovesToHosted = true
}

// ctx for what a person's act signs: where the log asks for their presence key, check answers, and each statement asks it.
// An act without it is refused there.
func withStorageMoveCheck(ctx context.Context, check SidecarPresenceCheck) context.Context {
	if check == nil {
		return ctx
	}
	return withSidecarActHold(ctx, func(countersignedBytes []byte, presence bool) (*bridge.WebAuthnEvidence, error) {
		if !presence {
			return nil, nil
		}
		return check(countersignedBytes)
	})
}

// What a step's run and the engine tell each other in GoOn's ctx about a repo that is closed on this device (owner decision
// 1396). Safe for concurrent use.
type storageMoveDoor struct {
	// Whether the files may go now, asked again right before a repo closes.
	mayGo func(ctx context.Context) bool
	// The run looks again at whether it may go on.
	opened func()
	// Such a repo alone moves: the person paused the move, or it failed.
	closedOnly bool
	closed     atomic.Bool
}

// The context's key for a move's door.
type storageMoveDoorKey struct{}

// A context whose calls go through the door.
func withStorageMoveDoor(ctx context.Context, door *storageMoveDoor) context.Context {
	return context.WithValue(ctx, storageMoveDoorKey{}, door)
}

// The door in ctx, nil for a call that no runner makes.
func storageMoveDoorOf(ctx context.Context) *storageMoveDoor {
	door, _ := ctx.Value(storageMoveDoorKey{}).(*storageMoveDoor)
	return door
}

// Says whether a repo is closed on this device now.
func (self *storageMoveDoor) set(closed bool) {
	if self != nil && self.closed.Swap(closed) && !closed && self.opened != nil {
		self.opened()
	}
}

// Whether a repo may close here now.
func (self *storageMoveDoor) allows(ctx context.Context) bool {
	return self == nil || !self.closedOnly && (self.mayGo == nil || self.mayGo(ctx))
}

// This Sidecar's runner, made on first use.
func (self *Sidecar) StorageMoves() *StorageMoves {
	self.storage.movesLock.Lock()
	defer self.storage.movesLock.Unlock()
	if moves, ok := self.storage.moves.(*StorageMoves); ok {
		return moves
	}
	moves := &StorageMoves{
		sidecar:     self,
		goOnWithout: (&storageMoveWithout{sidecar: self}).goOnWithout,
		served: func(ctx context.Context) (*StorageServedMoves, error) {
			if api := self.computeApi(); api != nil {
				return api.StorageMoves(ctx)
			}
			return nil, ErrStorageMoveAway
		},
		report: func(ctx context.Context, report *StorageMoveReport) error {
			if api := self.computeApi(); api != nil {
				return api.ReportStorageMove(ctx, report)
			}
			return ErrStorageMoveAway
		},
		inFront:    self.appInFront,
		metered:    self.meteredForMoves,
		useMetered: map[Id]bool{},
	}
	if newStorageTeamMover != nil {
		moves.mover = newStorageTeamMover(self)
	}
	if newStorageHomeMover != nil {
		moves.homeMover = newStorageHomeMover(self)
	}
	self.storage.moves = moves
	return moves
}

// Reports whether this device's connection costs by the byte, as the host learns it. A host that never says so is read
// by its search conditions (SetSearchConditions).
func (self *Sidecar) SetMetered(metered bool) {
	self.storage.movesLock.Lock()
	changed := self.storage.metered == nil || *self.storage.metered != metered
	self.storage.metered = &metered
	self.storage.movesLock.Unlock()
	if changed {
		self.wakeStorageMoves()
	}
}

// Whether a move waits for another connection: one that was said to cost by the byte, and on a phone one of which
// nothing was said.
func (self *Sidecar) meteredForMoves() bool {
	self.storage.movesLock.Lock()
	metered := self.storage.metered
	self.storage.movesLock.Unlock()
	if metered != nil {
		return *metered
	}
	return self.foregroundOnly() && self.reportedMetered()
}

// Whether the host's search conditions say so, or nothing was reported.
func (self *Sidecar) reportedMetered() bool {
	if self.settings.Search == nil {
		return true
	}
	conditions, _ := self.SearchConditions()
	return !conditions.Unmetered
}

// Lets the runner look again at what it waits for, and go on with a move that a kill or the app's end cut off. Called as
// the app comes and goes, as the plan's limits are answered and as the connection changes.
func (self *Sidecar) wakeStorageMoves() {
	if self.migrationEnrollment() != nil {
		// not in the caller's time, which may be the app's own: an act of the person's may be waiting for our servers
		go self.StorageMoves().goOn()
	}
}

// Whether the record is this device's part of a move to our servers. The second device's isn't of the whole storage.
func (self *SidecarMigration) toServers() bool {
	return self.Stage != "" || self.Whole && self.Reason == SidecarMigrationUpgrade
}

// Whether this device brings the storage home from our servers.
func (self *SidecarMigration) fromServers() bool {
	return self.home() && self.Home.Direction == StorageHomeFromServers && !self.Home.Elsewhere
}

// Whether the record is only left to say why the move ended before anything had moved. It takes another yes to begin again.
func (self *SidecarMigration) endedBeforeStop() bool {
	return self.State == SidecarMigrationFailed && self.Upgrade != nil && self.Upgrade.Ended
}

// The move that this device's records hold open, nil for none.
func (self *StorageMoves) open() *SidecarMigration {
	engine := self.sidecar.StorageMigrations()
	if engine == nil {
		return nil
	}
	migrations, err := engine.List()
	if err != nil {
		return nil
	}
	for _, migration := range migrations {
		if (migration.toServers() || migration.home()) && migration.State != SidecarMigrationDone && !migration.endedBeforeStop() {
			return migration
		}
	}
	return nil
}

// Whether such a move is under way, which keeps a daemon from ending while it is idle. One that waits for the payment
// isn't, however long that takes: it goes on at the daemon's next start.
func (self *StorageMoves) Open() bool {
	migration := self.open()
	if migration.homeStopped() {
		return true
	}
	if migration == nil || migration.State != SidecarMigrationRunning {
		return false
	}
	if migration.home() {
		return !migration.Home.Elsewhere
	}
	switch migration.Stage {
	case StorageMoveStageLog, StorageMoveStageFiles, StorageMoveStageSwitch, StorageMoveStageTogether:
		return true
	}
	return false
}

// What the runner knows of a move beside its record.
func (self *StorageMoves) View(migrationId Id) StorageMoveView {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.job == nil || self.job.migrationId != migrationId {
		return StorageMoveView{}
	}
	return self.job.view
}

// Our servers take no move of this network's now, which is offered on none of its devices then. One that began goes on.
var errStorageMoveClosed = fmt.Errorf("%w: our servers take no move now", ErrStorageMigrationUnknown)

// Whether our servers' limits say so. Before they have answered, the look asks them itself.
func (self *StorageMoves) closed() bool {
	limits, known := self.sidecar.StorageLimits()
	return known && !limits.StorageMoveOpen
}

// Has our servers' limits read again where they took no move, at most once in storageMoveElsewhereQuietInterval: the
// person may be back from the payment that opens it. Without an answer the last one stays.
func (self *StorageMoves) askClosed(ctx context.Context) {
	if !self.closed() {
		return
	}
	due := func() bool {
		now := self.sidecar.clock.Now()
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !self.closedAskedAt.IsZero() && now.Sub(self.closedAskedAt) < storageMoveElsewhereQuietInterval {
			return false
		}
		self.closedAskedAt = now
		return true
	}()
	if !due {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, storageMoveServedTimeout)
	defer cancel()
	if err := self.sidecar.refreshStorageLimits(ctx, self.sidecar.computeApi()); err != nil {
		self.sidecar.log.Infof("[storage]whether our servers take a move by now was not read: %s", err)
	}
}

// What would move to a Team's storage from this device, or why it can't; nil where nothing of the network's storage is
// outside our servers, and where they take no move now. It changes nothing.
func (self *StorageMoves) Look(ctx context.Context) (*StorageTeamLook, error) {
	// somebody opened the page, maybe back from the payment
	self.askClosed(ctx)
	self.goOn()
	if self.closed() {
		return nil, nil
	}
	if self.mover != nil {
		look, err := self.mover.Look(ctx)
		if errors.Is(err, errStorageMoveClosed) {
			return nil, nil
		}
		if err != nil {
			if wait := storageMoveAwayWait(err); wait != StorageMoveWaitNone {
				return &StorageTeamLook{Blocked: string(wait)}, nil
			}
			return nil, err
		}
		if look != nil {
			if look.Blocked == "" && 0 < look.ByteCount {
				// a price that isn't known leaves its line out
				if served, err := self.Served(ctx); err == nil {
					look.IncludedByteCount = served.IncludedByteCount
					look.MonthNanoUsd = StorageMonthNanoUsd(look.ByteCount-served.IncludedByteCount, served.MonthNanoUsdPerGb)
				}
			}
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if previous := self.look; previous != nil && look.Blocked == "" && previous.Blocked == "" &&
				storageTeamDevicesEqual(look.LetIn, previous.LetIn) && storageTeamDevicesEqual(look.Others, previous.Others) &&
				storageStaysEqual(look.Stays, previous.Stays) && look.JoinsAdmins() == previous.JoinsAdmins() {
				// the offer keeps its id while the person reads it. With other devices it is another offer, which a yes to the
				// first one doesn't start: the yes gives exactly the devices that the page named full access
				look.MigrationId = previous.MigrationId
			}
			self.look = look
			return look, nil
		}
	}
	// this device holds none of it: our servers say who does
	served, err := self.Served(ctx)
	if err != nil {
		if wait := storageMoveAwayWait(err); wait != StorageMoveWaitNone {
			return &StorageTeamLook{Blocked: string(wait)}, nil
		}
		return nil, err
	}
	if served.Log != StorageServedLogDevices {
		return nil, nil
	}
	// which one they don't know where the network has three devices or more, and this device does where it uses that store
	name := served.LogDeviceName
	if mode, holderId, _ := self.sidecar.knownStorageModeAndHolder(); mode == StorageModeNetwork && holderId != nil {
		name = cmp.Or(self.sidecar.storageServedName(*holderId), name)
	}
	return &StorageTeamLook{Blocked: StorageMoveBlockedDevice, BlockedName: name}, nil
}

// Whether both name the same devices, in any order.
func storageTeamDevicesEqual(a []StorageTeamDevice, b []StorageTeamDevice) bool {
	return len(a) == len(b) && !slices.ContainsFunc(a, func(device StorageTeamDevice) bool {
		return !slices.Contains(b, device)
	})
}

// The devices of what is offered: this one, and each that follows or gets full access.
func (self *StorageTeamLook) Devices() []*StorageMoveDevice {
	devices := []*StorageMoveDevice{{This: true, State: StorageMoveDeviceWaiting, ByteCount: self.ByteCount}}
	of := func(device StorageTeamDevice) *StorageMoveDevice {
		for _, known := range devices {
			if known.ClientId == device.ClientId && !known.This {
				return known
			}
		}
		added := &StorageMoveDevice{ClientId: device.ClientId, Name: device.Name, Phone: device.Phone, State: StorageMoveDeviceNone}
		devices = append(devices, added)
		return added
	}
	for _, device := range self.Others {
		of(device).State = StorageMoveDeviceWaiting
	}
	for _, device := range self.LetIn {
		letIn := of(device)
		letIn.LetIn, letIn.PairedMillis = true, device.PairedMillis
	}
	return devices
}

// The devices of a move, own being this device's part of it, nil for none: the parts that have begun elsewhere as our
// servers have them, and those that are still to come.
func (self *StorageMoves) Devices(ctx context.Context, own *SidecarMigration) []*StorageMoveDevice {
	devices := []*StorageMoveDevice{}
	if own != nil {
		report := storageMoveReportOf(own, self.View(own.MigrationId).WaitsFor)
		devices = append(devices, &StorageMoveDevice{
			This: true, State: storageMoveDeviceStateOf(own.State, own.Stage), WaitsFor: report.WaitsFor,
			ByteCount: report.ByteCount, MovedByteCount: report.MovedByteCount,
		})
	}
	return self.withOthers(ctx, append(devices, self.Elsewhere().Devices(self.sidecar.clock.Now())...))
}

// The devices of a move that this device has no part in, for a page that has our servers' answer itself.
func (self *StorageMoves) ServedDevices(ctx context.Context, served *StorageServedMoves) []*StorageMoveDevice {
	return self.withOthers(ctx, served.Devices(self.sidecar.clock.Now()))
}

// devices with those whose part is still to come.
func (self *StorageMoves) withOthers(ctx context.Context, devices []*StorageMoveDevice) []*StorageMoveDevice {
	known := map[Id]bool{}
	for _, device := range devices {
		known[device.ClientId] = true
	}
	if self.mover != nil {
		others, err := self.mover.Others(ctx)
		if err != nil {
			self.sidecar.log.Infof("[storage]the devices whose storage is still to come were not read: %s", err)
		}
		for _, other := range others {
			if !known[other.ClientId] {
				devices = append(devices, &StorageMoveDevice{
					ClientId: other.ClientId, Name: other.Name, Phone: other.Phone,
					State: StorageMoveDeviceWaiting, WaitsFor: StorageMoveWaitDevice,
				})
			}
		}
	}
	return devices
}

// The network's move as a device shows it that has no part in it (StorageServedMoves.Shown), nil also where this device
// has a part of its own.
func (self *StorageMoves) ElsewhereShown() *StorageServedMove {
	shown := self.Elsewhere().Shown()
	if shown == nil {
		return nil
	}
	if engine := self.sidecar.StorageMigrations(); engine != nil {
		if migrations, err := engine.List(); err == nil && slices.ContainsFunc(migrations, (*SidecarMigration).toServers) {
			return nil
		}
	}
	return shown
}

// The person's yes to what was looked at: records the move and begins it. The answer is its record. check is their presence
// key's, nil for none, as every act here takes it.
func (self *StorageMoves) Start(ctx context.Context, migrationId Id, origin SidecarActOrigin, check SidecarPresenceCheck) (*SidecarMigration, error) {
	if _, err := self.engineFor(origin); err != nil {
		return nil, err
	}
	self.actLock.Lock()
	defer self.actLock.Unlock()
	if migration := self.open(); migration != nil {
		// a second yes to the same move
		self.goOnHeld()
		return migration, nil
	}
	self.stateLock.Lock()
	look := self.look
	self.stateLock.Unlock()
	if look == nil || look.Blocked != "" || look.MigrationId != migrationId {
		return nil, ErrStorageMigrationUnknown
	}
	if self.mover == nil {
		return nil, ErrStorageMigrationIncomplete
	}
	migration, err := self.mover.Agree(withStorageMoveCheck(ctx, check), look, origin)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	self.look = nil
	self.stateLock.Unlock()
	self.goOnHeld()
	return migration, nil
}

// Whom the ask of a second device named to the person, as its record had them (owner decision 1394).
type StorageSecondNames struct {
	// SidecarMigration.ReaderNames.
	ReaderNames []string
	// SidecarMigration.DepositingNames.
	DepositingNames []string
}

// Whether migration names the same.
func (self StorageSecondNames) in(migration *SidecarMigration) bool {
	return slices.Equal(self.ReaderNames, migration.ReaderNames) && slices.Equal(self.DepositingNames, migration.DepositingNames)
}

// The person's yes, on their second device, to bring in what it stores (owner decision 1357), and the move goes on. names
// are those that the person read. Where the record names others by now the yes is none: the answer is the record, still at
// StorageMoveStageAsk, for the person to read.
func (self *StorageMoves) ApproveSecond(ctx context.Context, migrationId Id, names StorageSecondNames, origin SidecarActOrigin, check SidecarPresenceCheck) (*SidecarMigration, error) {
	engine, err := self.engineFor(origin)
	if err != nil {
		return nil, err
	}
	if self.mover == nil {
		return nil, ErrStorageMigrationIncomplete
	}
	self.actLock.Lock()
	defer self.actLock.Unlock()
	migration, err := engine.Get(migrationId)
	if err != nil {
		return nil, err
	}
	if migration.Stage == StorageMoveStageAsk {
		if !names.in(migration) {
			return migration, nil
		}
		if err := self.mover.ApproveSecondStorage(withStorageMoveCheck(ctx, check), migrationId, names); err != nil {
			return nil, err
		}
		if migration, err = engine.Get(migrationId); err != nil {
			return nil, err
		}
	}
	// else a second yes to the same
	self.goOnHeld()
	self.changed()
	return migration, nil
}

// Whether the move asks for the person's yes on this device and names just names, so a yes to them is taken.
func (self *StorageMoves) AsksWith(migrationId Id, names StorageSecondNames) bool {
	engine := self.sidecar.StorageMigrations()
	if engine == nil {
		return false
	}
	migration, err := engine.Get(migrationId)
	return err == nil && migration.Stage == StorageMoveStageAsk && names.in(migration)
}

// Whether the move asks for the person's yes on this device.
func (self *StorageMoves) Asks(migrationId Id) bool {
	engine := self.sidecar.StorageMigrations()
	if engine == nil {
		return false
	}
	migration, err := engine.Get(migrationId)
	return err == nil && migration.Stage == StorageMoveStageAsk
}

// The plan that the network has now where that keeps files with our servers, pro or team, "" where it doesn't or isn't
// known.
func (self *StorageMoves) Plan() string {
	if limits, known := self.sidecar.StorageLimits(); known {
		switch limits.Tier {
		case storageTierPro, storageTierTeam:
			return limits.Tier
		}
	}
	return ""
}

// Tells every page that shows a move to read it again.
func (self *StorageMoves) changed() {
	self.sidecar.storage.moveVersion.Add(1)
	self.sidecar.StorageChanged()
}

// Whether migrationId is a move to a Team's storage of this device's, or the id of what was looked at.
func (self *StorageMoves) Holds(migrationId Id) bool {
	self.stateLock.Lock()
	looked := self.look != nil && self.look.Blocked == "" && self.look.MigrationId == migrationId
	self.stateLock.Unlock()
	if looked {
		return true
	}
	engine := self.sidecar.StorageMigrations()
	if engine == nil {
		return false
	}
	migration, err := engine.Get(migrationId)
	return err == nil && migration.toServers()
}

// Whether the yes to what was looked at gives another device full access.
func (self *StorageMoves) LetsIn(migrationId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.look != nil && self.look.MigrationId == migrationId && 0 < len(self.look.LetIn)
}

// Stops the move at the next point that it can go on from.
func (self *StorageMoves) Pause(migrationId Id, origin SidecarActOrigin) (*SidecarMigration, error) {
	engine, err := self.engineFor(origin)
	if err != nil {
		return nil, err
	}
	self.actLock.Lock()
	defer self.actLock.Unlock()
	migration, err := engine.Get(migrationId)
	if err != nil {
		return nil, err
	}
	pauses := migration.Stage == StorageMoveStageFiles || migration.Stage == StorageMoveStageWait
	if migration.home() {
		// the copy alone: what is closed for everybody from then on opens at the move's end
		pauses = !migration.Home.Committed && !migration.Home.Elsewhere
	}
	if !pauses || migration.State != SidecarMigrationRunning {
		// the log goes whole or not at all, and before and after the files there is nothing to stop
		return nil, ErrStorageMigrationState
	}
	// the run ends first, so that nobody else writes the record
	self.end(migrationId)
	migration, err = engine.updateRecord(migrationId, func(migration *SidecarMigration) {
		if migration.State == SidecarMigrationRunning {
			migration.State = SidecarMigrationPaused
		}
	})
	if err != nil {
		return nil, err
	}
	if migration.toServers() {
		go self.tell(self.sidecar.ctx, migration, StorageMoveWaitNone)
	}
	if migration.closedRepo() != nil {
		// nobody could write to it for as long as the pause takes
		self.goOnHeld()
	}
	return migration, nil
}

// Goes on with a move that the person paused or that failed.
func (self *StorageMoves) Resume(migrationId Id, origin SidecarActOrigin) (*SidecarMigration, error) {
	engine, err := self.engineFor(origin)
	if err != nil {
		return nil, err
	}
	self.actLock.Lock()
	defer self.actLock.Unlock()
	migration, err := engine.Get(migrationId)
	if err != nil {
		return nil, err
	}
	if migration.endedBeforeStop() {
		// what the person read of it is all that it was kept for, and the page offers the move again
		return nil, errors.Join(ErrStorageMigrationUnknown, engine.forget(migrationId))
	}
	switch migration.State {
	case SidecarMigrationRunning:
	case SidecarMigrationPaused, SidecarMigrationFailed:
		// neither has a run, but for a repo that is still closed here, and that one would write its own state over this
		self.end(migrationId)
		migration, err = engine.updateRecord(migrationId, func(migration *SidecarMigration) {
			migration.State, migration.Error = SidecarMigrationRunning, ""
		})
		if err != nil {
			return nil, err
		}
	default:
		return nil, ErrStorageMigrationState
	}
	self.goOnHeld()
	return migration, nil
}

// Lets this move go on over a connection that costs by the byte, until this process ends.
func (self *StorageMoves) UseMetered(migrationId Id, origin SidecarActOrigin) (*SidecarMigration, error) {
	engine, err := self.engineFor(origin)
	if err != nil {
		return nil, err
	}
	self.actLock.Lock()
	defer self.actLock.Unlock()
	migration, err := engine.Get(migrationId)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	self.useMetered[migrationId] = true
	self.stateLock.Unlock()
	self.goOnHeld()
	return migration, nil
}

// The person's answer about the device that StorageMoveWaitRemovedDevice names, and the move goes on.
func (self *StorageMoves) AnswerRemovedDevice(ctx context.Context, migrationId Id, remove bool, origin SidecarActOrigin, check SidecarPresenceCheck) (*SidecarMigration, error) {
	return self.answer(migrationId, origin, func(mover StorageTeamMover) error {
		return mover.AnswerRemovedDevice(withStorageMoveCheck(ctx, check), migrationId, remove)
	})
}

// Ends the answer of the session that StorageMoveWaitSession names, and the move goes on.
func (self *StorageMoves) PauseSession(ctx context.Context, migrationId Id, origin SidecarActOrigin) (*SidecarMigration, error) {
	return self.answer(migrationId, origin, func(mover StorageTeamMover) error {
		return mover.PauseSession(ctx, migrationId)
	})
}

// Gives the person's answer to the mover, goes on, and reads the move again.
func (self *StorageMoves) answer(migrationId Id, origin SidecarActOrigin, act func(mover StorageTeamMover) error) (*SidecarMigration, error) {
	engine, err := self.engineFor(origin)
	if err != nil {
		return nil, err
	}
	if self.mover == nil {
		return nil, ErrStorageMigrationIncomplete
	}
	if err := act(self.mover); err != nil {
		return nil, err
	}
	self.goOn()
	return engine.Get(migrationId)
}

// Goes on without the device that did the moving, which leaves the network (owner decision 1292), and without the repos in
// leave: those that a *StorageMoveLeftError before it named, and that the person was shown.
func (self *StorageMoves) GoOnWithout(ctx context.Context, migrationId Id, origin SidecarActOrigin, check SidecarPresenceCheck, leave ...Id) error {
	if err := storageMigrateConfirmed(origin); err != nil {
		return err
	}
	if err := self.goOnWithout(withStorageMoveCheck(ctx, check), migrationId, leave); err != nil {
		return err
	}
	// our servers say it otherwise now
	self.stateLock.Lock()
	self.elsewhereAt = time.Time{}
	self.stateLock.Unlock()
	self.goOn()
	self.changed()
	return nil
}

// The moves that other devices of the network make, as our servers have them, with what they say of the network's files;
// no moves before the first answer. It answers the last answer at once and waits for nobody: a list doesn't stand still
// while this device has no connection. An older answer is asked for again beside it, and every page is told where that
// says something else.
func (self *StorageMoves) Elsewhere() *StorageServedMoves {
	now := self.sidecar.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	interval := storageMoveElsewhereQuietInterval
	switch {
	case self.elsewhereOld:
		// a page that is open looks once as it is told, and not again by itself
		interval = 0
	case self.elsewhereMissed, self.elsewhere != nil && 0 < len(self.elsewhere.Moves):
		interval = storageMoveElsewhereInterval
	}
	stale := self.elsewhereAt.IsZero() || interval <= now.Sub(self.elsewhereAt)
	if stale && !self.elsewhereAsked && self.sidecar.ctx != nil && self.sidecar.ctx.Err() == nil {
		self.elsewhereAsked, self.elsewhereAt, self.elsewhereOld = true, now, false
		go self.askElsewhere()
	}
	if self.elsewhere == nil {
		return &StorageServedMoves{}
	}
	return self.elsewhere.named(self.sidecar.storageServedName)
}

// Hears that the network's log came to our servers, or that the holder of its store fell silent, which a device that moves
// the storage does as it goes off on the way. An answer that named no move is from before: the next look asks again, that of a
// page that is open at once.
func (self *StorageMoves) elsewhereOutdated() {
	heard := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.elsewhereOld || self.elsewhereAt.IsZero() {
			return false
		}
		self.elsewhereOld = true
		return true
	}()
	if heard {
		self.changed()
	}
}

// Tells the moves' runner that the log came, where a build has one.
func init() {
	sidecarHostedLogCame = func(sidecar *Sidecar) { sidecar.StorageMoves().elsewhereOutdated() }
}

// Asks our servers for Elsewhere. Without an answer the last one stays, and a look storageMoveElsewhereInterval later asks
// again.
func (self *StorageMoves) askElsewhere() {
	servedCtx, cancel := context.WithTimeout(self.sidecar.ctx, storageMoveServedTimeout)
	defer cancel()
	served, err := self.served(servedCtx)
	own := map[Id]bool{}
	if engine := self.sidecar.StorageMigrations(); err == nil && engine != nil {
		if migrations, err := engine.List(); err == nil {
			for _, migration := range migrations {
				own[migration.MigrationId] = true
			}
		}
	}
	changed := false
	self.stateLock.Lock()
	self.elsewhereAsked, self.elsewhereMissed = false, err != nil
	if err == nil {
		elsewhere := *served
		elsewhere.Moves = []*StorageServedMove{}
		for _, move := range served.Moves {
			if move != nil && !own[move.MigrationId] {
				elsewhere.Moves = append(elsewhere.Moves, move)
			}
		}
		last := self.elsewhere
		if last == nil {
			last = &StorageServedMoves{}
		}
		changed = last.Files != elsewhere.Files || last.NeedNanoUsd != elsewhere.NeedNanoUsd ||
			!slices.EqualFunc(last.Moves, elsewhere.Moves, func(a *StorageServedMove, b *StorageServedMove) bool { return *a == *b })
		self.elsewhere = &elsewhere
	}
	// what was heard while the question was under way outdates its answer too, and an open page looks only as it is told
	changed = changed || self.elsewhereOld
	self.stateLock.Unlock()
	if changed {
		self.changed()
	}
}

// The engine for a person's confirmed act.
func (self *StorageMoves) engineFor(origin SidecarActOrigin) (*StorageMigrationEngine, error) {
	if err := storageMigrateConfirmed(origin); err != nil {
		return nil, err
	}
	engine := self.sidecar.StorageMigrations()
	if engine == nil {
		return nil, ErrSidecarNoIdentity
	}
	return engine, nil
}

// What going on without move's lost device, which removes it, does to its app: a DeviceSignOut* value.
func (self *StorageMoves) LostSignOut(ctx context.Context, move *StorageServedMove) string {
	switch {
	case move == nil || !move.Lost:
		return DeviceSignOutNone
	case move.SidecarId == (Id{}):
		// our servers don't say which it is
		return DeviceSignOutUnless
	}
	return self.sidecar.lostDeviceSignOut(ctx, move.SidecarId)
}

// Our servers' answer now, within its time.
func (self *StorageMoves) Served(ctx context.Context) (*StorageServedMoves, error) {
	ctx, cancel := context.WithTimeout(ctx, storageMoveServedTimeout)
	defer cancel()
	served, err := self.served(ctx)
	if err != nil {
		return nil, err
	}
	return served.named(self.sidecar.storageServedName), nil
}

// Runs the open move if it may run, or lets its run look again at what it waits for.
func (self *StorageMoves) goOn() {
	self.actLock.Lock()
	defer self.actLock.Unlock()
	self.goOnHeld()
}

// goOn under actLock.
func (self *StorageMoves) goOnHeld() {
	migration := self.open()
	if migration == nil && self.mover != nil && self.sidecar.ctx != nil && !self.closed() {
		next, err := self.upNext(self.sidecar.ctx)
		if next == nil && err == nil {
			next, err = self.mover.Next(self.sidecar.ctx)
		}
		if err != nil {
			self.sidecar.log.Infof("[storage]this device's part of the move to our servers was not read: %s", err)
		}
		if next != nil {
			defer self.changed()
		}
		migration = next
	}
	if migration == nil || migration.State != SidecarMigrationRunning && migration.closedRepo() == nil && !migration.homeStopped() ||
		migration.home() && self.homeMover == nil || !migration.home() && self.mover == nil ||
		migration.Stage == StorageMoveStageAsk && !migration.Second.closedHere() {
		// at ask nothing runs, and our servers hear nothing. What a change-over closed here opens first, and needs no yes
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if job := self.job; job != nil && job.ctx.Err() == nil {
		if job.migrationId == migration.MigrationId {
			select {
			case job.wake <- struct{}{}:
			default:
			}
			return
		}
		job.cancel()
	}
	if self.sidecar.ctx == nil || self.sidecar.ctx.Err() != nil {
		return
	}
	ctx, cancel := context.WithCancel(self.sidecar.ctx)
	job := &storageMoveJob{
		migrationId: migration.MigrationId,
		ctx:         ctx,
		cancel:      cancel,
		done:        make(chan struct{}),
		wake:        make(chan struct{}, 1),
		view:        StorageMoveView{Active: true},
	}
	self.job = job
	go self.run(job)
}

// Ends the run of migrationId and waits for it.
func (self *StorageMoves) end(migrationId Id) {
	self.stateLock.Lock()
	job := self.job
	self.stateLock.Unlock()
	if job != nil && job.migrationId == migrationId {
		job.cancel()
		<-job.done
	}
}

// One move's run: a step, or a wait, until the move is done, paused or failed, or this Sidecar ends.
func (self *StorageMoves) run(job *storageMoveJob) {
	defer func() {
		self.stateLock.Lock()
		if self.job == job {
			self.job = nil
		}
		self.stateLock.Unlock()
		job.cancel()
		close(job.done)
		self.changed()
		select {
		case <-job.wake:
			// it came after this run's last look: a Resume of what had just failed, say
			go self.goOn()
		default:
		}
	}()
	engine := self.sidecar.StorageMigrations()
	if engine == nil {
		return
	}
	// since when the hosted store hasn't heard of the payment, zero for no such thing
	var unheardSince time.Time
	// the wait before the next look for a device or a connection that is away
	backInterval := storageMoveBackInterval
	for job.ctx.Err() == nil {
		migration, err := engine.Get(job.migrationId)
		if err != nil {
			return
		}
		if migration.State != SidecarMigrationRunning && migration.closedRepo() == nil && !migration.homeStopped() {
			// done; a pause ends the run before it writes the record
			self.told(job.ctx, job, migration, true)
			return
		}
		if !self.inFront() {
			// nothing runs while the app is closed, and nothing is shown
			self.await(job, 0)
			continue
		}
		wait, needNanoUsd, err := self.step(job, engine, migration)
		if job.ctx.Err() != nil {
			return
		}
		if errors.Is(err, errStorageMovePaymentUnheard) {
			// the person has paid and reads nothing else here, unless the store keeps to it
			err = nil
			now := self.sidecar.clock.Now()
			if unheardSince.IsZero() {
				unheardSince = now
			}
			if now.Sub(unheardSince) < storageMovePaidTimeout {
				self.show(job, StorageMoveWaitNone, 0)
				self.await(job, storageMovePaidInterval)
				continue
			}
		} else {
			unheardSince = time.Time{}
		}
		if errors.Is(err, errStorageMoveStopped) {
			// the loop says at once what it waits for now
			continue
		}
		if err != nil {
			self.sidecar.log.Warningf("[storage]the move of the storage stopped: %s", err)
			after := migration
			if migration.State == SidecarMigrationRunning {
				var saveErr error
				if after, saveErr = engine.updateRecord(job.migrationId, func(migration *SidecarMigration) {
					migration.State, migration.Error = SidecarMigrationFailed, err.Error()
				}); saveErr != nil {
					return
				}
				if after.toServers() || after.fromServers() {
					self.tell(job.ctx, after, StorageMoveWaitNone)
				}
			}
			if after.closedRepo() == nil && !after.homeStopped() {
				return
			}
			// the repo that is closed here is tried again for as long as this process lives
			self.show(job, StorageMoveWaitServer, 0)
			self.await(job, storageMoveSlowInterval)
			continue
		}
		self.show(job, wait, needNanoUsd)
		if wait != StorageMoveWaitNone {
			self.told(job.ctx, job, migration, false)
			interval := storageMoveRetryInterval
			switch wait {
			case StorageMoveWaitPayment:
				interval = storageMoveSlowInterval
			case StorageMoveWaitDevice, StorageMoveWaitConnection:
				interval = backInterval
				backInterval = min(2*backInterval, storageMoveRetryInterval)
			}
			if self.await(job, interval) {
				// something came back, and may not be ready yet
				backInterval = storageMoveBackInterval
			}
			continue
		}
		backInterval = storageMoveBackInterval
		if after, err := engine.Get(job.migrationId); err == nil && after.State == migration.State && after.Stage == migration.Stage &&
			(!after.home() || after.Home.Elsewhere || after.Home.Stage == migration.Home.Stage) {
			// not paid yet, something left to clean, or the first device not done
			interval := storageMoveRetryInterval
			switch after.Stage {
			case StorageMoveStagePay, StorageMoveStageCleaning, StorageMoveStageWait:
				interval = storageMoveSlowInterval
			}
			self.await(job, interval)
		}
	}
}

// Waits until something may have changed, which it reports, or for interval, 0 for a change alone.
func (self *StorageMoves) await(job *storageMoveJob, interval time.Duration) (woken bool) {
	var after <-chan time.Time
	if 0 < interval {
		after = self.sidecar.clock.After(interval)
	}
	select {
	case <-job.ctx.Done():
	case <-job.wake:
		return true
	case <-after:
	}
	return false
}

// The device that holds the store in use answers again: a move that waits for something that was away looks at once.
func (self *StorageMoves) holderAnswers() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.job == nil {
		return
	}
	switch self.job.view.WaitsFor {
	case StorageMoveWaitDevice, StorageMoveWaitConnection, StorageMoveWaitServer:
		select {
		case self.job.wake <- struct{}{}:
		default:
		}
	}
}

// The next step of the move, or what it waits for. An error ends the move as failed.
func (self *StorageMoves) step(job *storageMoveJob, engine *StorageMigrationEngine, migration *SidecarMigration) (wait StorageMoveWait, needNanoUsd int64, err error) {
	if migration.home() {
		return self.stepHome(job, engine, migration)
	}
	if migration.Second.closedHere() || migration.Stage == StorageMoveStageSwitch && migration.Second != nil && migration.Second.Closed {
		// what a change-over closed on this device opens again, here or with our servers, whatever the files wait for
		self.show(job, StorageMoveWaitNone, 0)
		self.told(job.ctx, job, migration, false)
		return self.runStep(job, engine, migration, false)
	}
	if migration.closedRepo() != nil {
		// it waits for nothing: the engine brings it to its end or opens it here again
		self.show(job, StorageMoveWaitNone, 0)
		self.told(job.ctx, job, migration, false)
		return self.runStep(job, engine, migration, true)
	}
	switch migration.Stage {
	case StorageMoveStageAsk:
		// it asks once more (storage_second_enter.go), and nothing runs until the person said yes
		self.show(job, StorageMoveWaitNone, 0)
		return StorageMoveWaitNone, 0, nil
	case StorageMoveStageLog, StorageMoveStageCleaning, StorageMoveStageWait:
		// the log is small, and the person waits for it on the page: it doesn't wait for another connection. The cleaning
		// needs none
		self.show(job, StorageMoveWaitNone, 0)
		self.told(job.ctx, job, migration, false)
		return self.runStep(job, engine, migration, false)
	case StorageMoveStagePay:
		self.show(job, StorageMoveWaitNone, 0)
		self.told(job.ctx, job, migration, false)
		served, err := self.Served(job.ctx)
		if err != nil {
			if self.unpaid(job) {
				// the page goes on saying "until you've paid", whatever keeps the answer away
				return StorageMoveWaitNone, 0, nil
			}
			if wait := storageMoveAwayWait(err); wait != StorageMoveWaitNone {
				return wait, 0, nil
			}
			return StorageMoveWaitServer, 0, nil
		}
		unpaid := served.Files != StorageServedFilesGo && served.Files != StorageServedFilesCredit
		self.stateLock.Lock()
		job.unpaid = unpaid
		self.stateLock.Unlock()
		self.show(job, StorageMoveWaitNone, 0)
		if unpaid {
			return StorageMoveWaitNone, 0, nil
		}
	}
	if wait, needNanoUsd := self.filesWait(job.ctx, job.migrationId); wait != StorageMoveWaitNone {
		return wait, needNanoUsd, nil
	}
	self.show(job, StorageMoveWaitNone, 0)
	self.told(job.ctx, job, migration, false)
	return self.runStep(job, engine, migration, true)
}

// What the files of a move wait for now, and the credit that is missing.
func (self *StorageMoves) filesWait(ctx context.Context, migrationId Id) (wait StorageMoveWait, needNanoUsd int64) {
	if self.waitsForUnmetered(migrationId) {
		return StorageMoveWaitUnmetered, 0
	}
	served, err := self.Served(ctx)
	if err != nil {
		if wait := storageMoveAwayWait(err); wait != StorageMoveWaitNone {
			return wait, 0
		}
		return StorageMoveWaitServer, 0
	}
	switch served.Files {
	case StorageServedFilesGo:
		return StorageMoveWaitNone, 0
	case StorageServedFilesUnpaid:
		return StorageMoveWaitPayment, 0
	}
	// what has moved stays, and the rest waits
	return StorageMoveWaitCredit, served.NeedNanoUsd
}

// Whether our servers said last that the job's files wait for the payment.
func (self *StorageMoves) unpaid(job *storageMoveJob) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return job.unpaid
}

// Whether the files of a move wait for another connection.
func (self *StorageMoves) waitsForUnmetered(migrationId Id) bool {
	self.stateLock.Lock()
	use := self.useMetered[migrationId]
	self.stateLock.Unlock()
	return !use && self.metered()
}

// A step that ended because the move may not run here any more: the app is closed, or the connection costs by the byte.
var errStorageMoveStopped = errors.New("storage: the move may not run here now")

// The hosted store refused a file of a move up for want of the payment that our servers had just answered is there.
var errStorageMovePaymentUnheard = errors.New("storage: the hosted store hasn't heard of the payment")

// Lets the engine go on for as long as the move may run here, and says what it waits for where it couldn't.
func (self *StorageMoves) runStep(job *storageMoveJob, engine *StorageMigrationEngine, migration *SidecarMigration, files bool) (wait StorageMoveWait, needNanoUsd int64, err error) {
	ctx, cancel := context.WithCancel(job.ctx)
	door := &storageMoveDoor{closedOnly: !migration.home() && migration.State != SidecarMigrationRunning}
	door.closed.Store(migration.closedRepo() != nil)
	door.mayGo = func(ctx context.Context) bool {
		wait, needNanoUsd = self.filesWait(ctx, job.migrationId)
		return wait == StorageMoveWaitNone
	}
	door.opened = func() {
		select {
		case job.wake <- struct{}{}:
		default:
		}
	}
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		report := self.sidecar.clock.After(storageMoveReportInterval)
		for {
			// asked at once too, since the last change may have come before the step
			if !self.inFront() || files && !door.closed.Load() && self.waitsForUnmetered(job.migrationId) {
				cancel()
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-job.wake:
			case <-report:
				if migration, err := engine.Get(job.migrationId); err == nil {
					self.changed()
					self.told(ctx, job, migration, false)
				}
				report = self.sidecar.clock.After(storageMoveReportInterval)
			}
		}
	}()
	if migration.home() {
		err = self.homeMover.GoOn(ctx, job.migrationId)
	} else {
		err = self.mover.GoOn(withStorageMoveDoor(ctx, door), job.migrationId)
	}
	stopped := ctx.Err() != nil
	cancel()
	<-watched
	waitsFor := func(wait StorageMoveWait, name string, count int) (StorageMoveWait, int64, error) {
		self.stateLock.Lock()
		job.waitsForName, job.waitsForCount = name, count
		self.stateLock.Unlock()
		return wait, 0, nil
	}
	var removed *StorageMoveRemovedDeviceError
	var session *StorageMoveSessionError
	switch {
	case errors.As(err, &removed):
		return waitsFor(StorageMoveWaitRemovedDevice, removed.Name, 1)
	case errors.As(err, &session):
		return waitsFor(StorageMoveWaitSession, session.Name, session.Count)
	}
	switch {
	case stopped:
		return StorageMoveWaitNone, 0, errStorageMoveStopped
	case errors.Is(err, errStorageMoveStopped) && wait != StorageMoveWaitNone:
		// no repo may close here now, and mayGo said why
		return wait, needNanoUsd, nil
	case err == nil, errors.Is(err, errStorageMoveStopped):
		// the loop reads what stands
		return StorageMoveWaitNone, 0, err
	case errors.Is(err, ErrStorageMoveApproval):
		return StorageMoveWaitApproval, 0, nil
	case errors.Is(err, errStorageEnclaveRestart):
		return StorageMoveWaitEnclaveRestart, 0, nil
	case files && !migration.home() && IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT):
		// the files go only once our servers said that they may (filesWait)
		return StorageMoveWaitPayment, 0, errStorageMovePaymentUnheard
	case errors.Is(err, ErrStorageMoveUnpaid):
		return StorageMoveWaitPayment, 0, nil
	case errors.Is(err, ErrStorageDiskFull), errors.Is(err, syscall.ENOSPC):
		return StorageMoveWaitRoom, 0, nil
	case migration.home() && migration.Home.Direction != StorageHomeFromServers && storageMoveDeviceAway(err):
		// both stores are the person's own devices', and our servers have no part in it
		return StorageMoveWaitDevice, 0, nil
	}
	if wait := storageMoveAwayWait(err); wait != StorageMoveWaitNone {
		return wait, 0, nil
	}
	return StorageMoveWaitNone, 0, err
}

// Whether err says that the device that holds the other store is away. One that refuses is there (StorageHolderLink).
func storageMoveDeviceAway(err error) bool {
	offline, away := EvsHolderOfflineOf(err)
	return errors.Is(err, ErrStorageHolderOffline) || away && !offline.Moving && !errors.Is(err, ErrSocketDenied) && !errors.Is(err, ErrSocketBusy)
}

// What a move waits for after a call to our servers failed: their answer, or a connection to them; "" where err is
// neither, a refusal among them.
func storageMoveAwayWait(err error) StorageMoveWait {
	var refusal *SidecarApiError
	if errors.As(err, &refusal) {
		if refusal.Status == http.StatusPaymentRequired {
			return StorageMoveWaitCredit
		}
		if refusal.Status == http.StatusTooManyRequests || http.StatusInternalServerError <= refusal.Status || errors.Is(err, ErrStorageMoveAway) {
			return StorageMoveWaitServer
		}
		return StorageMoveWaitNone
	}
	// by its type and not by a Timeout method, which a disk's error has too
	var request *url.Error
	var connection *net.OpError
	var name *net.DNSError
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return StorageMoveWaitServer
	case errors.As(err, &request), errors.As(err, &connection), errors.As(err, &name):
		return StorageMoveWaitConnection
	case errors.Is(err, ErrStorageMoveAway):
		return StorageMoveWaitServer
	}
	return StorageMoveWaitNone
}

// Shows what the move waits for.
func (self *StorageMoves) show(job *storageMoveJob, wait StorageMoveWait, needNanoUsd int64) {
	view := StorageMoveView{WaitsFor: wait, NeedNanoUsd: needNanoUsd, Active: true}
	if engine := self.sidecar.StorageMigrations(); engine != nil && wait != StorageMoveWaitNone {
		if migration, err := engine.Get(job.migrationId); err == nil {
			if closed := migration.closedRepo(); closed != nil {
				view.ClosedName = closed.Name
			}
		}
	}
	self.stateLock.Lock()
	view.Unpaid = job.unpaid
	if wait == StorageMoveWaitRemovedDevice || wait == StorageMoveWaitSession {
		view.WaitsForName, view.WaitsForCount = job.waitsForName, job.waitsForCount
	}
	changed := job.view != view
	job.view = view
	self.stateLock.Unlock()
	if changed {
		self.changed()
	}
}

// Tells our servers where the job's move is, where that is news, where they haven't heard for a while, or always. It ends
// with ctx, so that a pause and a step's end don't wait for an answer.
func (self *StorageMoves) told(ctx context.Context, job *storageMoveJob, migration *SidecarMigration, always bool) {
	if !migration.toServers() && !migration.fromServers() {
		// our servers show their own moves. Another device learns of this one from the log, which names the new holder
		return
	}
	self.stateLock.Lock()
	wait, reported, reportedAt := job.view.WaitsFor, job.reported, job.reportedAt
	self.stateLock.Unlock()
	report := storageMoveReportOf(migration, wait)
	now := self.sidecar.clock.Now()
	if report == reported && !always && now.Sub(reportedAt) < storageMoveHeardInterval {
		return
	}
	if self.tell(ctx, migration, wait) {
		self.stateLock.Lock()
		job.reported, job.reportedAt = report, now
		self.stateLock.Unlock()
	}
}

// Sends a move's report, and whether it arrived. The next one makes up for one that didn't.
func (self *StorageMoves) tell(ctx context.Context, migration *SidecarMigration, wait StorageMoveWait) bool {
	if ctx == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, storageMoveServedTimeout)
	defer cancel()
	report := storageMoveReportOf(migration, wait)
	if err := self.report(ctx, &report); err != nil {
		self.sidecar.log.Infof("[storage]our servers were not told where the move is: %s", err)
		return false
	}
	return true
}

// A move's report: its counts, and nothing that names a repo.
func storageMoveReportOf(migration *SidecarMigration, wait StorageMoveWait) StorageMoveReport {
	report := StorageMoveReport{MigrationId: migration.MigrationId, State: migration.Stage.LogStep(), WaitsFor: wait}
	switch migration.State {
	case SidecarMigrationPaused, SidecarMigrationFailed, SidecarMigrationDone:
		report.State = string(migration.State)
	default:
		if migration.Stage == StorageMoveStageCleaning {
			// for everybody else it is done
			report.State = string(SidecarMigrationDone)
		} else if report.State == "" {
			report.State = "moving"
		}
	}
	if migration.fromServers() {
		// nothing is freed there before all of it has arrived, so what counts is what is here
		report.Home, report.RepoCount, report.ByteCount = true, int64(len(migration.MovingRepos())), migration.ByteCount
		report.MovedRepoCount, report.MovedByteCount = migration.HomeProgress()
		report.MovedRepoCount, report.MovedByteCount = min(report.MovedRepoCount, report.RepoCount), min(report.MovedByteCount, report.ByteCount)
		return report
	}
	for _, repo := range migration.MovingRepos() {
		report.RepoCount += 1
		report.ByteCount += repo.ByteCount
		if repo.Step == SidecarMigrationStepFreed {
			report.MovedRepoCount += 1
			report.MovedByteCount += repo.ByteCount
		}
	}
	return report
}

// Changes a record that no run holds, and answers it.
func (self *StorageMigrationEngine) updateRecord(migrationId Id, change func(migration *SidecarMigration)) (*SidecarMigration, error) {
	release, err := self.claimRun(migrationId)
	if err != nil {
		return nil, err
	}
	defer release()
	migration, err := self.Get(migrationId)
	if err != nil {
		return nil, err
	}
	change(migration)
	return migration.clone(), self.save(migration)
}
