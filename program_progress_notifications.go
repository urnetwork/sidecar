//go:build !ios_extension && !sidecar_http

// Local admission for opt-in finish notices (DESIGN-UI Q-UI-99). The member's
// sealed store keeps preferences and receipts for observed finishes.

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
	programFinishMarker   byte              = 1
)

var errProgramFinishScope = errors.New("program finish notice has no matching local run")

// Fields for a local consumer to find the encrypted state it can render.
// This is a private identity, with no plan fields or serialized wire shape.
type programFinishNotice struct {
	programId    Id
	runId        Id
	goalRevision uint64
	kind         programFinishKind
}

// The address is an opaque digest of typed identities. A goal and each run
// outcome have distinct receipt keys.
func (self programFinishNotice) path() string {
	var key [2*len(Id{}) + 1 + 8]byte
	copy(key[:len(Id{})], self.programId[:])
	copy(key[len(Id{}):], self.runId[:])
	key[2*len(Id{})] = byte(self.kind)
	binary.BigEndian.PutUint64(key[2*len(Id{})+1:], self.goalRevision)
	digest := sha256.Sum256(key[:])
	return "seen/" + hex.EncodeToString(digest[:])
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
	return self.observe(programFinishNotice{programId: run.programId, runId: run.runId, goalRevision: plan.GoalRevision, kind: programFinishGoalDone})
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
	return self.observe(programFinishNotice{programId: run.programId, runId: run.runId, kind: kind})
}

// A member selects one verified local run and its entry agent.
func (self *programFinishNotifications) matchesRun(run programFinishRun) bool {
	return run.memberId == self.memberId && run.programId != (Id{}) && run.runId != (Id{}) && run.entryAgentId != (Id{})
}

// Records the first observation. A retry of a finish seen while opted out
// remains suppressed after the member changes their preference.
func (self *programFinishNotifications) observe(notice programFinishNotice) (*programFinishNotice, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	path := notice.path()
	seen, err := self.hasMarkerWithLock(path)
	if err != nil || seen {
		return nil, err
	}
	enabled, err := self.hasMarkerWithLock(programFinishPreferencePath(notice.programId))
	if err != nil {
		return nil, err
	}
	if err := self.writeMarkerWithLock(path); err != nil {
		return nil, err
	}
	if !enabled {
		return nil, nil
	}
	return &notice, nil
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

// Commits a one-byte marker atomically before admitting a local notice.
func (self *programFinishNotifications) writeMarkerWithLock(path string) error {
	writer, err := self.store.Create(path)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write([]byte{programFinishMarker}); err != nil {
		return err
	}
	testHookBarrier("program.finish.commit.before", path)
	err = writer.Commit()
	testHookBarrier("program.finish.commit.after", path)
	return err
}
