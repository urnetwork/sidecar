//go:build !ios_extension && !sidecar_http

// Local admission for opt-in finish notices (DESIGN-UI Q-UI-99, T14's "Tell me when it finishes"). The member's
// sealed store keeps preferences and one pending or settled receipt per finish. A ProgramFinishNotifier watches this
// device's Harness for its program runs' goals done and runs stopped or failed, admits each once, and hands the
// device content-free notices to put into words; the network's wake carries nothing of them.
//
// A schedule that stops working is told whether or not the member opted in (§29.10; owner decision 1256): the first
// failure in a row, and a pause. Those come from the schedule's own history (ProgramScheduler.Watch).

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"sync"
)

// A binding from the verified owner-side run source. Goal reports must also
// come from the run's entry agent.
type programFinishRun struct {
	memberId     Id
	programId    Id
	runId        Id
	entryAgentId Id
}

// Reasons a member can opt in to hear that work finished.
type programFinishKind byte

const (
	programFinishGoalDone programFinishKind = 1
	programFinishStopped  programFinishKind = 2
	programFinishFailed   programFinishKind = 3
	// a scheduled run failed, the first in a row, and the schedule goes on
	programFinishScheduleFailed programFinishKind = 4
	// a scheduled run failed in a way that stays, so its schedule paused
	programFinishSchedulePaused programFinishKind = 5

	programFinishMarker             byte = 1
	programFinishPendingMarker      byte = 2
	programFinishAcknowledgedMarker byte = 3
	programFinishOptedOutMarker     byte = 4
	programFinishRunKeyBytes             = 2 * len(Id{})
	programFinishKeyBytes                = programFinishRunKeyBytes + 1 + 8
	programFinishReceiptBytes            = 1 + programFinishKeyBytes + len(Id{})
)

var errProgramFinishScope = errors.New("program finish notice has no matching local run")

// Fields for a local consumer to find the encrypted state it can render.
// This is a private identity, with no plan fields or serialized wire shape.
type programFinishNotice struct {
	programId    Id
	runId        Id
	entryAgentId Id
	goalRevision uint64
	kind         programFinishKind
}

// The fixed key identifies the program, run, and distinct goal or outcome.
func (self programFinishNotice) key() [programFinishKeyBytes]byte {
	var key [programFinishKeyBytes]byte
	copy(key[:len(Id{})], self.programId[:])
	copy(key[len(Id{}):programFinishRunKeyBytes], self.runId[:])
	key[programFinishRunKeyBytes] = byte(self.kind)
	binary.BigEndian.PutUint64(key[programFinishRunKeyBytes+1:], self.goalRevision)
	return key
}

// The recovered queue is scoped to one opaque program and run pair.
func programFinishRunPrefix(programId Id, runId Id) string {
	var key [programFinishRunKeyBytes]byte
	copy(key[:len(Id{})], programId[:])
	copy(key[len(Id{}):], runId[:])
	digest := sha256.Sum256(key[:])
	return "finishes/" + hex.EncodeToString(digest[:]) + "/"
}

// The stable receipt address is also the identity of any local dispatch.
func (self programFinishNotice) path() string {
	key := self.key()
	digest := sha256.Sum256(key[:])
	return programFinishRunPrefix(self.programId, self.runId) + hex.EncodeToString(digest[:])
}

// Keeps the one-byte receipts written by the earlier admission-only format settled.
func (self programFinishNotice) earlierPath() string {
	key := self.key()
	digest := sha256.Sum256(key[:])
	return "seen/" + hex.EncodeToString(digest[:])
}

// A typed receipt contains its state, key, and verified entry agent.
func (self programFinishNotice) receiptBytes(state byte) []byte {
	key := self.key()
	data := make([]byte, programFinishReceiptBytes)
	data[0] = state
	copy(data[1:1+len(key)], key[:])
	copy(data[1+len(key):], self.entryAgentId[:])
	return data
}

// Checks the recovered reason and the exact program, run and entry binding.
func (self programFinishNotice) belongsTo(run programFinishRun) bool {
	if self.programId != run.programId || self.runId != run.runId || self.entryAgentId != run.entryAgentId {
		return false
	}
	switch self.kind {
	case programFinishGoalDone:
		return self.goalRevision > 0
	case programFinishStopped, programFinishFailed, programFinishScheduleFailed, programFinishSchedulePaused:
		return self.goalRevision == 0
	default:
		return false
	}
}

// Whether the notice is of a schedule, which needs no opt-in and may be of a run that started no agent.
func (self programFinishKind) ofSchedule() bool {
	return self == programFinishScheduleFailed || self == programFinishSchedulePaused
}

// One owner per member and local store namespace. Safe for concurrent calls.
type programFinishNotifications struct {
	store    SidecarStore
	memberId Id

	stateLock sync.Mutex
}

// Opens the confirmed member's namespace in the network's durable sealed store.
func newProgramFinishNotifications(store SidecarStore, memberId Id) (*programFinishNotifications, error) {
	if store == nil || memberId == (Id{}) {
		return nil, errProgramFinishScope
	}
	store, err := store.Directory("program-progress-notifications/"+memberId.String(), "program-progress-notifications")
	if err != nil {
		return nil, err
	}
	return &programFinishNotifications{store: store, memberId: memberId}, nil
}

// The preference uses a member-local key independent of the program manifest.
func programFinishPreferencePath(programId Id) string {
	digest := sha256.Sum256(programId[:])
	return "enabled/" + hex.EncodeToString(digest[:])
}

// Reads the program's preference. A program without a preference starts off.
func (self *programFinishNotifications) enabled(programId Id) (bool, error) {
	if programId == (Id{}) {
		return false, errProgramFinishScope
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.hasMarkerWithLock(programFinishPreferencePath(programId))
}

// Updates the program's preference after the member changes it.
func (self *programFinishNotifications) setEnabled(programId Id, enabled bool) error {
	if programId == (Id{}) {
		return errProgramFinishScope
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	path := programFinishPreferencePath(programId)
	if enabled {
		return self.writeMarkerWithLock(path)
	}
	testHookBarrier("program.finish.remove.before", path)
	err := self.store.Remove(path)
	testHookBarrier("program.finish.remove.after", path)
	return err
}

// Admits a completed finite goal from the exact local entry agent and run.
func (self *programFinishNotifications) observeGoal(run programFinishRun, agentId Id, update *HarnessWorkUpdate) (*programFinishNotice, error) {
	if !self.matchesRun(run) || agentId != run.entryAgentId {
		return nil, errProgramFinishScope
	}
	if update == nil {
		return nil, nil
	}
	if update.RunId != run.runId || (update.ProgramId != nil && *update.ProgramId != run.programId) {
		return nil, errProgramFinishScope
	}
	plan := update.Work
	if plan == nil || plan.OpenEnded || plan.Truncated || plan.Goal == "" || len(plan.Steps) == 0 ||
		plan.Counts.Todo+plan.Counts.Doing+plan.Counts.Blocked != 0 {
		return nil, nil
	}
	if plan.GoalRevision == 0 || plan.GoalRevision > plan.Revision || plan.Revision != update.Revision {
		return nil, errProgramFinishScope
	}
	return self.observe(programFinishNotice{programId: run.programId, runId: run.runId, entryAgentId: run.entryAgentId,
		goalRevision: plan.GoalRevision, kind: programFinishGoalDone})
}

// Admits stopped or failed outcomes supplied by the authoritative run closer.
func (self *programFinishNotifications) observeTerminal(run programFinishRun, outcome AgentWorkOutcome) (*programFinishNotice, error) {
	if !self.matchesRun(run) {
		return nil, errProgramFinishScope
	}
	var kind programFinishKind
	switch outcome {
	case AgentWorkOutcomeStopped:
		kind = programFinishStopped
	case AgentWorkOutcomeFailed:
		kind = programFinishFailed
	default:
		return nil, nil
	}
	return self.observe(programFinishNotice{programId: run.programId, runId: run.runId, entryAgentId: run.entryAgentId, kind: kind})
}

// Admits a schedule's failure or pause at run, once. Where the member opted in and was already told of the run's own
// end, that says it.
func (self *programFinishNotifications) observeSchedule(programId Id, runId Id, kind programFinishKind) (*programFinishNotice, error) {
	if programId == (Id{}) || runId == (Id{}) || !kind.ofSchedule() {
		return nil, errProgramFinishScope
	}
	return self.observe(programFinishNotice{programId: programId, runId: runId, kind: kind})
}

// Whether the same run's failure is pending or was shown already as the other thing it is: a schedule's and the run's
// own are one to the person.
func (self *programFinishNotifications) toldWithLock(notice programFinishNotice) (bool, error) {
	switch notice.kind {
	case programFinishStopped, programFinishFailed, programFinishScheduleFailed, programFinishSchedulePaused:
	default:
		return false, nil
	}
	entries, err := self.store.List(programFinishRunPrefix(notice.programId, notice.runId))
	if err != nil {
		return false, err
	}
	for _, entry := range entries {
		receipt, other, err := self.readReceiptWithLock(entry.Name)
		if err != nil {
			return false, err
		}
		if other != nil && other.kind != programFinishGoalDone && other.kind.ofSchedule() != notice.kind.ofSchedule() &&
			receipt[0] != programFinishOptedOutMarker {
			return true, nil
		}
	}
	return false, nil
}

// A member selects one verified local run and its entry agent.
func (self *programFinishNotifications) matchesRun(run programFinishRun) bool {
	return run.memberId == self.memberId && run.programId != (Id{}) && run.runId != (Id{}) && run.entryAgentId != (Id{})
}

// Records the first observation and any pending dispatch in the same file.
// A replay syncs the exact receipt before its source can retire the event.
// Only nextPending hands a receipt to a dispatcher.
func (self *programFinishNotifications) observe(notice programFinishNotice) (*programFinishNotice, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	path := notice.path()
	receipt, observed, err := self.readReceiptWithLock(path)
	if err != nil {
		return nil, err
	}
	if observed != nil && *observed != notice {
		return nil, errProgramFinishScope
	}
	if receipt != nil {
		return nil, self.writeReceiptWithLock(path, receipt)
	}
	earlierPath := notice.earlierPath()
	seen, err := self.hasMarkerWithLock(earlierPath)
	if err != nil {
		return nil, err
	}
	if seen {
		return nil, self.writeMarkerWithLock(earlierPath)
	}
	wanted := notice.kind.ofSchedule()
	if !wanted {
		if wanted, err = self.hasMarkerWithLock(programFinishPreferencePath(notice.programId)); err != nil {
			return nil, err
		}
	}
	if wanted {
		told, err := self.toldWithLock(notice)
		if err != nil {
			return nil, err
		}
		wanted = !told
	}
	if !wanted {
		return nil, self.writeReceiptWithLock(path, notice.receiptBytes(programFinishOptedOutMarker))
	}
	if err := self.writeReceiptWithLock(path, notice.receiptBytes(programFinishPendingMarker)); err != nil {
		return nil, err
	}
	return &notice, nil
}

// Returns the next pending notice for the current verified run and preference.
// A prior commit may have renamed the file before its directory sync failed.
// Recommit the same pending identity before handing it to a local dispatcher.
func (self *programFinishNotifications) nextPending(run programFinishRun) (*programFinishNotice, error) {
	if !self.matchesRun(run) {
		return nil, errProgramFinishScope
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	enabled, err := self.hasMarkerWithLock(programFinishPreferencePath(run.programId))
	if err != nil || !enabled {
		return nil, err
	}
	entries, err := self.store.List(programFinishRunPrefix(run.programId, run.runId))
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		receipt, notice, err := self.readReceiptWithLock(entry.Name)
		if err != nil {
			return nil, err
		}
		if notice == nil {
			continue
		}
		if !notice.belongsTo(run) {
			return nil, errProgramFinishScope
		}
		if receipt[0] != programFinishPendingMarker {
			continue
		}
		if err := self.writeReceiptWithLock(entry.Name, receipt); err != nil {
			return nil, err
		}
		return notice, nil
	}
	return nil, nil
}

// Settles a returned notice after a dispatcher accepts its stable identity.
// The dispatcher can receive the same identity again if an acknowledgement
// is lost. Repeating the acknowledgement makes the settled state durable.
func (self *programFinishNotifications) acknowledge(run programFinishRun, notice programFinishNotice) error {
	ofSchedule := notice.kind.ofSchedule() && run.memberId == self.memberId && run.programId != (Id{}) && run.runId != (Id{})
	if !self.matchesRun(run) && !ofSchedule || !notice.belongsTo(run) {
		return errProgramFinishScope
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	path := notice.path()
	receipt, observed, err := self.readReceiptWithLock(path)
	if err != nil {
		return err
	}
	if observed == nil || *observed != notice {
		return errProgramFinishScope
	}
	switch receipt[0] {
	case programFinishPendingMarker:
		receipt[0] = programFinishAcknowledgedMarker
	case programFinishAcknowledgedMarker:
	default:
		return errProgramFinishScope
	}
	return self.writeReceiptWithLock(path, receipt)
}

// Reads the canonical bytes and, for typed receipts, checks their sealed path.
// A one-byte receipt preserves deduplication but provides no entry binding.
func (self *programFinishNotifications) readReceiptWithLock(path string) ([]byte, *programFinishNotice, error) {
	reader, err := self.store.Open(path)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, int64(programFinishReceiptBytes)+1))
	if err != nil {
		return nil, nil, err
	}
	if len(data) == 1 && data[0] == programFinishMarker {
		return data, nil, nil
	}
	if len(data) != programFinishReceiptBytes {
		return nil, nil, ErrSidecarStoreFailed
	}
	switch data[0] {
	case programFinishPendingMarker, programFinishAcknowledgedMarker, programFinishOptedOutMarker:
	default:
		return nil, nil, ErrSidecarStoreFailed
	}
	key := data[1 : 1+programFinishKeyBytes]
	notice := &programFinishNotice{
		programId:    Id(key[:len(Id{})]),
		runId:        Id(key[len(Id{}):programFinishRunKeyBytes]),
		entryAgentId: Id(data[1+programFinishKeyBytes:]),
		goalRevision: binary.BigEndian.Uint64(key[programFinishRunKeyBytes+1:]),
		kind:         programFinishKind(key[programFinishRunKeyBytes]),
	}
	if notice.path() != path {
		return nil, nil, ErrSidecarStoreFailed
	}
	return data, notice, nil
}

// Reads the whole small sealed marker and rejects a malformed preference or receipt.
func (self *programFinishNotifications) hasMarkerWithLock(path string) (bool, error) {
	reader, err := self.store.Open(path)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer reader.Close()
	var data [2]byte
	count, err := io.ReadFull(reader, data[:])
	if errors.Is(err, io.ErrUnexpectedEOF) && count == 1 && data[0] == programFinishMarker {
		return true, nil
	}
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return false, err
	}
	return false, ErrSidecarStoreFailed
}

// Commits a one-byte preference or settled marker.
func (self *programFinishNotifications) writeMarkerWithLock(path string) error {
	return self.writeReceiptWithLock(path, []byte{programFinishMarker})
}

// Replaces a sealed record atomically and syncs it through the store.
func (self *programFinishNotifications) writeReceiptWithLock(path string, data []byte) error {
	writer, err := self.store.Create(path)
	if err != nil {
		return err
	}
	defer writer.Close()
	count, err := writer.Write(data)
	if err != nil {
		return err
	}
	if count != len(data) {
		return io.ErrShortWrite
	}
	testHookBarrier("program.finish.commit.before", path)
	err = writer.Commit()
	testHookBarrier("program.finish.commit.after", path)
	return err
}

// Every pending notice of a schedule or of a program the member still has on, up to count, each recommitted before it
// is returned as nextPending does, in the store's order rather than the finishes'. A malformed receipt fails the whole
// read closed.
func (self *programFinishNotifications) pending(count int) ([]programFinishNotice, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entries, err := self.store.List("finishes/")
	if err != nil {
		return nil, err
	}
	notices := []programFinishNotice{}
	enabled := map[Id]bool{}
	for _, entry := range entries {
		if count <= len(notices) {
			break
		}
		receipt, notice, err := self.readReceiptWithLock(entry.Name)
		if err != nil {
			return nil, err
		}
		if notice == nil || receipt[0] != programFinishPendingMarker {
			continue
		}
		on, known := enabled[notice.programId]
		if notice.kind.ofSchedule() {
			on, known = true, true
		}
		if !known {
			on, err = self.hasMarkerWithLock(programFinishPreferencePath(notice.programId))
			if err != nil {
				return nil, err
			}
			enabled[notice.programId] = on
		}
		if !on {
			continue
		}
		if err := self.writeReceiptWithLock(entry.Name, receipt); err != nil {
			return nil, err
		}
		notices = append(notices, *notice)
	}
	return notices, nil
}

// Why a finish notifies its member (DESIGN-UI Q-UI-99): a goal done, or a run stopped or failed, for one who opted
// in; or a schedule whose run failed, or that paused, for each.
type ProgramFinishReason string

// The reasons a notice gives.
const (
	ProgramFinishReasonGoalDone ProgramFinishReason = "goal_done"
	ProgramFinishReasonStopped  ProgramFinishReason = "stopped"
	ProgramFinishReasonFailed   ProgramFinishReason = "failed"
	// a scheduled run failed after one that didn't, and the schedule's next time still runs
	ProgramFinishReasonScheduleFailed ProgramFinishReason = "schedule_failed"
	// a schedule paused until the person changes something, which its page says
	ProgramFinishReasonSchedulePaused ProgramFinishReason = "schedule_paused"
)

// The reason a stored kind names.
func (self programFinishKind) reason() ProgramFinishReason {
	switch self {
	case programFinishGoalDone:
		return ProgramFinishReasonGoalDone
	case programFinishStopped:
		return ProgramFinishReasonStopped
	case programFinishFailed:
		return ProgramFinishReasonFailed
	case programFinishScheduleFailed:
		return ProgramFinishReasonScheduleFailed
	case programFinishSchedulePaused:
		return ProgramFinishReasonSchedulePaused
	}
	return ""
}

// The stored kind of a reason, false for one no notice carries.
func programFinishKindOf(reason ProgramFinishReason) (programFinishKind, bool) {
	switch reason {
	case ProgramFinishReasonGoalDone:
		return programFinishGoalDone, true
	case ProgramFinishReasonStopped:
		return programFinishStopped, true
	case ProgramFinishReasonFailed:
		return programFinishFailed, true
	case ProgramFinishReasonScheduleFailed:
		return programFinishScheduleFailed, true
	case ProgramFinishReasonSchedulePaused:
		return programFinishSchedulePaused, true
	}
	return 0, false
}

// A finish for the device to put into words: identifiers and a reason alone, never a goal, a step, a name or a count.
// The device reads the program's name from its own verified definitions and writes the words in the person's locale.
// The same notice comes again until it is acknowledged, so a device keys what it shows by the whole notice.
type ProgramFinishNotice struct {
	ProgramId Id `json:"program"`
	RunId     Id `json:"run"`
	// The run's entry agent, whose goal or outcome it was. The zero id for a schedule's, whose run may have started
	// none: what it is about is on the program's page.
	AgentId Id                  `json:"agent"`
	Reason  ProgramFinishReason `json:"reason"`
	// The finished goal's revision for a goal done, which tells two goals of one run apart; 0 for a stop or failure.
	GoalRevision uint64 `json:"goal_revision,omitempty"`
}

// The notice a device is handed.
func (self programFinishNotice) public() *ProgramFinishNotice {
	return &ProgramFinishNotice{ProgramId: self.programId, RunId: self.runId, AgentId: self.entryAgentId,
		Reason: self.kind.reason(), GoalRevision: self.goalRevision}
}

// The stored identity a handed notice names, false for one no admission could have made.
func (self *ProgramFinishNotice) local() (programFinishNotice, bool) {
	if self == nil {
		return programFinishNotice{}, false
	}
	kind, ok := programFinishKindOf(self.Reason)
	if !ok {
		return programFinishNotice{}, false
	}
	return programFinishNotice{programId: self.ProgramId, runId: self.RunId, entryAgentId: self.AgentId,
		goalRevision: self.GoalRevision, kind: kind}, true
}

// The outcome a settlement's stop reason gives its run, as the run's frozen progress names it (AgentWorkProgress's
// end), for the two that notify; "" for any other, a run whose work simply ended among them.
func programFinishOutcome(stopReason string) AgentWorkOutcome {
	switch stopReason {
	case HarnessStopAborted, HarnessStopLostCall:
		return AgentWorkOutcomeStopped
	case HarnessStopError, HarnessStopDisclosureRequired, HarnessStopConnectionUnsafe, HarnessStopSessionUnconfirmed, HarnessStopSessionNotAsked:
		return AgentWorkOutcomeFailed
	}
	return ""
}

// What a ProgramFinishNotifier runs on.
type ProgramFinishNotifierArgs struct {
	// Required: the network's sealed local state (Sidecar.LocalStore), read at each use.
	Store func() SidecarStore
	// Required: the member's program records, read at each use: the member whose own vault they read is the one whose
	// switches and receipts are used, each member's their own.
	Programs func() (*ProgramStore, error)
	// Nil takes DefaultProgramSettings.
	Settings *ProgramSettings
	// Nil logs nothing.
	Log Logger
}

// One finish seen on the Harness, before the member's state admits it: a goal report or a terminal outcome of a
// program's entry agent and run.
type programFinishObservation struct {
	programId Id
	runId     Id
	agentId   Id
	update    *HarnessWorkUpdate
	outcome   AgentWorkOutcome
}

// The device's finish notices (DESIGN-UI Q-UI-99): each program's "Tell me when it finishes", off by default, and the
// goals done and the runs stopped or failed of the programs it is on for, as this device's Harness runs them, each
// one notice however often it is seen. Safe for concurrent use.
type ProgramFinishNotifier struct {
	store    func() SidecarStore
	member   func() (Id, error)
	settings *ProgramSettings
	log      Logger

	stateLock    sync.Mutex
	members      map[Id]*programFinishNotifications
	listeners    map[uint64]func(*ProgramFinishNotice)
	nextListener uint64
	observations []programFinishObservation
	draining     bool
	observed     uint64
	changed      chan struct{}
	closed       bool
}

// A notifier over args.
func NewProgramFinishNotifier(args *ProgramFinishNotifierArgs) (*ProgramFinishNotifier, error) {
	if args == nil || args.Store == nil || args.Programs == nil {
		return nil, fmt.Errorf("%w: a finish notifier needs its store and member", ErrProgramInvalid)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultProgramSettings()
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	programs := args.Programs
	member := func() (Id, error) {
		store, err := programs()
		if err != nil {
			return Id{}, err
		}
		scope, err := store.readableVaultScope()
		return scope.memberId, err
	}
	return newProgramFinishNotifier(args.Store, member, settings, log), nil
}

// A notifier whose member is member's answer at each use.
func newProgramFinishNotifier(store func() SidecarStore, member func() (Id, error), settings *ProgramSettings, log Logger) *ProgramFinishNotifier {
	return &ProgramFinishNotifier{store: store, member: member, settings: settings, log: log,
		members: map[Id]*programFinishNotifications{}, listeners: map[uint64]func(*ProgramFinishNotice){},
		changed: make(chan struct{})}
}

// The member's own namespace, one owner a member, so each read and write of a receipt runs under one lock.
func (self *ProgramFinishNotifier) local() (*programFinishNotifications, Id, error) {
	memberId, err := self.member()
	if err != nil {
		return nil, Id{}, err
	}
	if memberId == (Id{}) {
		return nil, Id{}, errProgramFinishScope
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if local := self.members[memberId]; local != nil {
		return local, memberId, nil
	}
	local, err := newProgramFinishNotifications(self.store(), memberId)
	if err != nil {
		return nil, Id{}, err
	}
	self.members[memberId] = local
	return local, memberId, nil
}

// Whether the member has "Tell me when it finishes" on for program: off until they turn it on.
func (self *ProgramFinishNotifier) Notify(programId Id) (bool, error) {
	local, _, err := self.local()
	if err != nil {
		return false, err
	}
	return local.enabled(programId)
}

// Turns the switch on or off for program, as the person's act. A finish while it was off is never announced, even
// once it is turned on again.
func (self *ProgramFinishNotifier) SetNotify(programId Id, notify bool) error {
	local, _, err := self.local()
	if err != nil {
		return err
	}
	return local.setEnabled(programId, notify)
}

// The member's notices still to show, of schedules and of programs still on, up to ProgramSettings.FinishPendingMaxCount, in no
// particular order: a device reads them as it starts and after each wake, and acknowledges each it has shown.
func (self *ProgramFinishNotifier) Pending() ([]*ProgramFinishNotice, error) {
	local, _, err := self.local()
	if err != nil {
		return nil, err
	}
	pending, err := local.pending(self.settings.FinishPendingMaxCount)
	if err != nil {
		return nil, err
	}
	notices := make([]*ProgramFinishNotice, 0, len(pending))
	for _, notice := range pending {
		notices = append(notices, notice.public())
	}
	return notices, nil
}

// Settles a notice the device has shown, so it never comes again. Acknowledging it twice is no error; a notice this
// member's state never admitted is refused.
func (self *ProgramFinishNotifier) Acknowledge(notice *ProgramFinishNotice) error {
	stored, ok := notice.local()
	if !ok {
		return fmt.Errorf("%w: not a finish notice", ErrProgramInvalid)
	}
	local, memberId, err := self.local()
	if err != nil {
		return err
	}
	run := programFinishRun{memberId: memberId, programId: stored.programId, runId: stored.runId,
		entryAgentId: stored.entryAgentId}
	return local.acknowledge(run, stored)
}

// Adds listener, which takes each notice as it is admitted and, at once, each one still pending. It can take the same
// notice more than once until it is acknowledged, and from more than one goroutine; it returns promptly, and is never
// called with the notifier's lock held. The answer removes it.
func (self *ProgramFinishNotifier) AddListener(listener func(*ProgramFinishNotice)) (func(), error) {
	if listener == nil {
		return nil, fmt.Errorf("%w: no listener", ErrProgramInvalid)
	}
	self.stateLock.Lock()
	id := self.nextListener
	self.nextListener += 1
	self.listeners[id] = listener
	self.stateLock.Unlock()
	remove := func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.listeners, id)
	}
	pending, err := self.Pending()
	if err != nil {
		remove()
		return nil, err
	}
	for _, notice := range pending {
		listener(notice)
	}
	return remove, nil
}

// Observes harness's program runs until the answer is called: each entry agent's goal done, from the work updates
// the Harness publishes, and its run stopped or failed, from its settlement. A child agent and an agent of no program
// are not observed. The subscription only filters and queues, so a slow store never holds the Harness's events.
func (self *ProgramFinishNotifier) Watch(harness *Harness) func() {
	if harness == nil {
		return func() {}
	}
	return harness.Subscribe(func(event *HarnessEvent) {
		if observation, ok := programFinishObservationOf(harness, event); ok {
			self.enqueue(observation)
		}
	})
}

// The finish an event shows for a program's entry agent, if any. The entry is the agent the program's run started
// with, which no other agent launched; its program is the one its spec and its run's root name.
func programFinishObservationOf(harness *Harness, event *HarnessEvent) (programFinishObservation, bool) {
	var observation programFinishObservation
	switch event.Type {
	case HarnessEventWorkUpdate:
		update := event.WorkUpdate()
		if update == nil || update.Work == nil {
			return observation, false
		}
		observation.update = update
	case HarnessEventAgentSettled:
		var stopReason string
		if !event.Decode("stopReason", &stopReason) {
			return observation, false
		}
		observation.outcome = programFinishOutcome(stopReason)
		if observation.outcome == "" {
			return observation, false
		}
	default:
		return observation, false
	}
	agentId, err := ParseId(event.Agent)
	if err != nil {
		return observation, false
	}
	agent, ok := harness.agentOf(agentId)
	if !ok || agent.parent != nil || agent.spec == nil || agent.spec.Program == nil {
		return observation, false
	}
	observation.programId, observation.agentId, observation.runId = *agent.spec.Program, agentId, agent.Run().Id()
	if observation.update != nil && observation.update.RunId != observation.runId {
		return observation, false
	}
	return observation, true
}

// Queues an observation for the member's state, starting the drain where none runs. A full queue drops it, logged.
func (self *ProgramFinishNotifier) enqueue(observation programFinishObservation) {
	self.stateLock.Lock()
	if self.closed {
		self.stateLock.Unlock()
		return
	}
	if self.settings.FinishQueueMaxCount <= len(self.observations) {
		self.stateLock.Unlock()
		self.log.Warningf("[programs]a program's finish was not observed: %d finishes already wait", self.settings.FinishQueueMaxCount)
		return
	}
	self.observations = append(self.observations, observation)
	start := !self.draining
	self.draining = true
	self.stateLock.Unlock()
	if start {
		go self.drain()
	}
}

// Admits the queued observations in order and hands each new notice to the listeners.
func (self *ProgramFinishNotifier) drain() {
	for {
		self.stateLock.Lock()
		if len(self.observations) == 0 || self.closed {
			self.observations = nil
			self.draining = false
			self.stateLock.Unlock()
			return
		}
		observation := self.observations[0]
		self.observations = self.observations[1:]
		self.stateLock.Unlock()

		notice, err := self.admit(observation)
		if err != nil {
			self.log.Warningf("[programs]a program's finish was not admitted: %v", err)
		}
		self.stateLock.Lock()
		self.observed += 1
		close(self.changed)
		self.changed = make(chan struct{})
		self.stateLock.Unlock()
		self.announce(notice)
	}
}

// Hands a new notice to the listeners, nil to none.
func (self *ProgramFinishNotifier) announce(notice *programFinishNotice) {
	if notice == nil {
		return
	}
	self.stateLock.Lock()
	listeners := slices.Collect(maps.Values(self.listeners))
	self.stateLock.Unlock()
	for _, listener := range listeners {
		listener(notice.public())
	}
}

// Admits what a schedule's failure tells the member, once however often it is given: reason is
// ProgramFinishReasonScheduleFailed or ProgramFinishReasonSchedulePaused.
func (self *ProgramFinishNotifier) TellSchedule(programId Id, runId Id, reason ProgramFinishReason) error {
	kind, ok := programFinishKindOf(reason)
	if !ok || !kind.ofSchedule() {
		return fmt.Errorf("%w: not a schedule's notice", ErrProgramInvalid)
	}
	local, _, err := self.local()
	if err != nil {
		return err
	}
	notice, err := local.observeSchedule(programId, runId, kind)
	if err != nil {
		return err
	}
	self.announce(notice)
	return nil
}

// Records one observation in its member's state: a new notice where the program is on and it was never seen.
func (self *ProgramFinishNotifier) admit(observation programFinishObservation) (*programFinishNotice, error) {
	local, memberId, err := self.local()
	if err != nil {
		return nil, err
	}
	run := programFinishRun{memberId: memberId, programId: observation.programId, runId: observation.runId,
		entryAgentId: observation.agentId}
	if observation.update != nil {
		return local.observeGoal(run, observation.agentId, observation.update)
	}
	return local.observeTerminal(run, observation.outcome)
}

// Waits until count observations in all have been admitted or refused, or ctx ends.
func (self *ProgramFinishNotifier) waitObserved(ctx context.Context, count uint64) error {
	for {
		self.stateLock.Lock()
		observed, changed := self.observed, self.changed
		self.stateLock.Unlock()
		if count <= observed {
			return nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Stops observing: what is queued is dropped, and an observation already admitting finishes.
func (self *ProgramFinishNotifier) close() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.closed = true
	self.observations = nil
}

// The Sidecar's notifier: its sealed local state, its member's program records, its settings.
func newSidecarProgramFinishNotifier(sidecar *Sidecar) (*ProgramFinishNotifier, error) {
	return NewProgramFinishNotifier(&ProgramFinishNotifierArgs{
		Store:    sidecar.LocalStore,
		Programs: sidecar.ProgramStore,
		Settings: sidecar.settings.Program,
		Log:      sidecar.log,
	})
}

// This Sidecar's finish notices, which watch its Harness: an error wrapping ErrComputeComponentUnavailable where there
// is no Harness.
func (self *Sidecar) ProgramFinishNotifier() (*ProgramFinishNotifier, error) {
	component, err := sidecarComputeComponent[sidecarHarness](self, harnessComponentName)
	if err != nil {
		return nil, err
	}
	if component.finishes == nil {
		return nil, fmt.Errorf("%w: %s: no finish notices", ErrComputeComponentUnavailable, harnessComponentName)
	}
	return component.finishes, nil
}
