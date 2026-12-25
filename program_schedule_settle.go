//go:build !ios_extension && !sidecar_http

// Ending a scheduled run that its runner's own stop cut off (DESIGN-COMPUTE §29.10, §41.8). A claim holds back every
// later run of its program until its end is written, and a daemon that stopped, or whose vault took no entry then, wrote
// none:
//
//	behind  this process knows the claims it has a run behind. Any other claim of this runner's has none, and never
//	        will: a claimed occurrence is used up
//	ended   before its next claim the runner writes the end that is missing, "stopped", with the time left alone, so
//	        what came due meanwhile is judged by the catch-up window as ever. An install is the exception: its own
//	        approval's worker takes it up again (§41.7)
//	kept    what a template's run delivers is sealed beside its claim on the runner before its person is asked, and
//	        again after each step that left the runner, so the end says which branch and pull request are the program's
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"sync"
	"time"
)

// The claims of one device that a run of this process stands behind: each run's id, with its program's.
type programScheduleRuns struct {
	stateLock sync.Mutex
	programs  map[Id]Id
}

// A run starts behind its claim.
func (self *programScheduleRuns) add(run, program Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.programs == nil {
		self.programs = map[Id]Id{}
	}
	self.programs[run] = program
}

// The run is over, whether or not its end got into the record.
func (self *programScheduleRuns) remove(run Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.programs, run)
}

// Whether the run goes on here.
func (self *programScheduleRuns) has(run Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	_, ok := self.programs[run]
	return ok
}

// Whether any run of the program goes on here.
func (self *programScheduleRuns) of(program Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, going := range self.programs {
		if going == program {
			return true
		}
	}
	return false
}

// The runner's claim whose end an active schedule doesn't hold, whichever approval it was made under. Nil for none.
func (self *programScheduleHistory) unended(head *programScheduleVersion, runner Id) *programScheduleVersion {
	if head == nil || head.body.GetState() != programScheduleStateActive || !bytes.Equal(head.body.GetRunnerSidecarId(), runner[:]) {
		return nil
	}
	for v := head; v != nil; {
		previous := self.entries[recordIdOf(v.body.GetReplaces())]
		switch v.body.GetLastOutcome() {
		case ProgramScheduleRunning:
			if previous == nil || previous.body.GetLastOutcome() != ProgramScheduleRunning || !bytes.Equal(previous.body.GetLastRunId(), v.body.GetLastRunId()) {
				if v.writer != runner {
					return nil
				}
				return v
			}
		case ProgramScheduleSkippedBusy, ProgramScheduleSkippedLate, ProgramScheduleSkippedLimit:
		default:
			return nil
		}
		v = previous
	}
	return nil
}

// The first schedule with a claim of this runner's that no run stands behind, and that claim. Both nil for none.
func (self *ProgramScheduler) cutOff(view *programScheduleView) (*programScheduleVersion, *programScheduleVersion, error) {
	for _, head := range view.history.heads {
		claim := view.history.unended(head, self.RunnerId)
		if claim == nil || self.Standing.runs.has(recordIdOf(claim.body.GetLastRunId())) {
			continue
		}
		asked, err := view.history.activation(claim)
		if err != nil {
			return nil, nil, err
		}
		if recordIdOf(claim.body.GetLastRunId()) == templateInstallRunId(asked.entryId) && bytes.Equal(head.body.GetApprovalId(), claim.body.GetApprovalId()) {
			// its worker takes it up again
			continue
		}
		return head, claim, nil
	}
	return nil, nil, nil
}

// read, once every claim of this runner's that no run stands behind has its end.
func (self *ProgramScheduler) readSettled(ctx context.Context, record *SidecarRecord, store *ProgramStore) (*programScheduleView, error) {
	for {
		view, err := self.read(ctx, record, store)
		if err != nil {
			return nil, err
		}
		_, claim, err := self.cutOff(view)
		if err != nil || claim == nil {
			return view, err
		}
		if err := self.Eligible(ctx, self.RunnerId); err != nil {
			return nil, err
		}
		if err := programScheduleSettle(ctx, func() error { return self.endCutOff(ctx, record, store) }); err != nil {
			return nil, err
		}
	}
}

// Writes the end of one such claim on a view read under the writer's lock.
func (self *ProgramScheduler) endCutOff(ctx context.Context, record *SidecarRecord, store *ProgramStore) error {
	record.programWriteLock.Lock()
	defer record.programWriteLock.Unlock()
	view, err := self.read(ctx, record, store)
	if err != nil {
		return err
	}
	head, claim, err := self.cutOff(view)
	if err != nil || claim == nil {
		return err
	}
	schedule, run := recordIdOf(head.body.GetScheduleId()), recordIdOf(claim.body.GetLastRunId())
	result, err := self.keptEnd(schedule, run)
	if err != nil {
		return err
	}
	if result == nil {
		result = &ProgramScheduleResult{Outcome: ProgramScheduleStopped}
		programs, err := store.standingView(ctx, recordIdOf(claim.body.GetProgramId()))
		if err != nil {
			return err
		}
		for _, version := range programs.versions {
			if version.Program == nil || version.Program.Kind != ProgramKindTemplate {
				continue
			}
			if digest, err := ProgramManifestSha256(version.Program); err == nil && bytes.Equal(digest[:], claim.body.GetManifestSha256()) {
				result.Template = &ProgramTemplateRunResult{State: ProgramTemplateRunStopped, Words: version.Program.Name + ": " + programRunCutOff}
				break
			}
		}
	}
	result.RunId, result.Due = run, time.UnixMilli(head.body.GetLastTimeMillis())
	if err := view.write(ctx, head, result); err != nil {
		return err
	}
	self.dropEnd(schedule)
	return nil
}

// What a run's record says where its runner stopped before the run's end.
const programRunCutOff = "its enclave stopped before the run ended"

// The end of a template's run as its runner keeps it until the record has it.
type programKeptEnd struct {
	Run     Id              `json:"run"`
	Outcome string          `json:"outcome"`
	Result  json.RawMessage `json:"result"`
}

// Where this runner keeps them, one file a schedule, sealed. Nil for nowhere.
func (self *ProgramScheduler) ends() (SidecarStore, error) {
	if self.kept != nil || self.runner == nil {
		return self.kept, nil
	}
	return self.runner.LocalStore().Directory("template-ends", "template-runs")
}

// Keeps what a run came to so far. An error says that it isn't kept, so nothing may leave the runner on it.
func (self *ProgramScheduler) keepEnd(schedule, run Id, outcome string, result *ProgramTemplateRunResult) error {
	store, err := self.ends()
	if err != nil || store == nil {
		return err
	}
	record, err := self.Standing.record()
	if err != nil {
		return err
	}
	// cut as it is kept, so redacted before: the record's own look at a kept end is too late for a value across the cut
	return programKeepEnd(store, schedule, run, outcome, result.redactedFor(record), &self.Standing.program)
}

// keepEnd in store.
func programKeepEnd(store SidecarStore, schedule, run Id, outcome string, result *ProgramTemplateRunResult, settings *ProgramSettings) error {
	raw, err := result.encode(settings)
	if err != nil || raw == nil {
		return errors.Join(ErrProgramInvalid, err)
	}
	data, err := json.Marshal(&programKeptEnd{Run: run, Outcome: outcome, Result: raw})
	if err != nil {
		return err
	}
	return evsCacheWriteBytes(store, schedule.String(), data)
}

// The kept end of this very run, nil for none. Only a store that may open later is an error.
func (self *ProgramScheduler) keptEnd(schedule, run Id) (*ProgramScheduleResult, error) {
	store, err := self.ends()
	if err != nil || store == nil {
		return nil, err
	}
	return programReadEnd(store, schedule, run, &self.Standing.program)
}

// keptEnd from store.
func programReadEnd(store SidecarStore, schedule, run Id, settings *ProgramSettings) (*ProgramScheduleResult, error) {
	reader, err := store.Open(schedule.String())
	if errors.Is(err, ErrSidecarStoreLocked) {
		return nil, err
	}
	if err != nil {
		return nil, nil
	}
	defer reader.Close()
	data, err := io.ReadAll(reader)
	if errors.Is(err, ErrSidecarStoreLocked) {
		return nil, err
	}
	end := &programKeptEnd{}
	if err != nil || json.Unmarshal(data, end) != nil || end.Run != run ||
		!slices.Contains([]string{ProgramScheduleCompleted, ProgramScheduleStopped, ProgramSchedulePausedTimeout}, end.Outcome) {
		return nil, nil
	}
	result := programTemplateRunResult(end.Result, settings)
	if result == nil {
		return nil, nil
	}
	return &ProgramScheduleResult{Outcome: end.Outcome, Template: result}, nil
}

// The record has the end, and its copy here goes. One left behind names a run that is over, and the schedule's next
// replaces it.
func (self *ProgramScheduler) dropEnd(schedule Id) {
	if store, err := self.ends(); err == nil && store != nil {
		_ = store.Remove(schedule.String())
	}
}
