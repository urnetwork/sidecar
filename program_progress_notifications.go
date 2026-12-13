//go:build !ios_extension && !sidecar_http

// Local admission for opt-in finish notices (DESIGN-UI Q-UI-99). The member's
// sealed store keeps preferences and one pending or settled receipt per finish.

package sidecar

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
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
	case programFinishStopped, programFinishFailed:
		return self.goalRevision == 0
	default:
		return false
	}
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
	enabled, err := self.hasMarkerWithLock(programFinishPreferencePath(notice.programId))
	if err != nil {
		return nil, err
	}
	if !enabled {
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
	if !self.matchesRun(run) || !notice.belongsTo(run) {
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
