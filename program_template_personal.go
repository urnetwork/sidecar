//go:build !ios_extension && !sidecar_http

// A person's Run of an installed template (DESIGN-COMPUTE §41.7, QD-2149). Their own device asks the approved enclave
// over its attested link, and the enclave's runner claims one run now, beside the schedule's timer and in the same
// signed history:
//
//	the claim   its run id is made from the entry it follows, so whoever reads the history again knows it for a
//	            person's Run; a claim that leaves the time alone under any other run id refuses the history
//	the clock   neither the claim nor its end moves the last occurrence, so the trigger's next one stays due
//	the day     it counts as any run does, once, on its claim's date; past the day's count nothing is claimed
//	overlap     nothing is claimed while another run of the program goes on, and an occurrence that comes due during
//	            this one is skipped as it would be during any other
//
// Everything after the claim is the scheduled run's own path: the approval, the pinned checks, the budgets, the
// isolation and the delivery.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// No active schedule of the person's, or one whose install its enclave has not finished.
	ErrProgramTemplateNotInstalled = errors.New("the template is not installed yet: install it, and wait for its first run to end")
	// Another run of the template goes on.
	ErrProgramTemplateRunBusy = errors.New("a run of the template is going on; it can run again once that ends")
	// The day's runs are used up.
	ErrProgramTemplateRunLimit = errors.New("the template has run as often as it may today")
	// The approved enclave is not there to ask.
	ErrProgramTemplateRunnerUnreachable = errors.New("the template's enclave does not answer, so nothing started; its schedule goes on once the enclave is back")
	// The approved enclave was asked and claimed nothing, or its answer was lost.
	ErrProgramTemplateRunRefused = errors.New("the template's enclave did not confirm a run; the template's history says whether one started")
)

// A claimed personal run.
type programPersonalStart struct {
	schedule Id
	run      Id
}

// The run id a person's Run has: one for each entry it can follow, so a claim is told from a timer's by reading it.
func programPersonalRunId(body *protocol.ProgramScheduleBody) Id {
	digest := sha256.New()
	digest.Write([]byte("ur template personal run\x00"))
	// each a fixed length, or the history refuses the entry before this is read
	for _, part := range [][]byte{body.GetScheduleId(), body.GetProgramId(), body.GetReplaces(), body.GetRunnerSidecarId(), body.GetApprovalId(), body.GetManifestSha256()} {
		digest.Write([]byte{byte(len(part))})
		digest.Write(part)
	}
	return Id(digest.Sum(nil)[:len(Id{})])
}

// Whether an entry's run is a person's Run that this same entry claims.
func programPersonalRun(claim *protocol.ProgramScheduleBody) bool {
	run := programPersonalRunId(claim)
	return claim.GetLastOutcome() == ProgramScheduleRunning && bytes.Equal(claim.GetLastRunId(), run[:])
}

// Whether body claims a person's Run after previous: its own run id, the time left alone, and no run still going.
func programPersonalClaim(previous, body *protocol.ProgramScheduleBody) bool {
	return programPersonalRun(body) && previous.GetLastOutcome() != ProgramScheduleRunning && body.GetLastTimeMillis() == previous.GetLastTimeMillis()
}

// The schedule entry a person's Run of a template follows now, and why there is none. Both sides read it: the person's
// device to say why before it asks, and the runner under its writer's lock.
func (self *programScheduleView) personalRun(ctx context.Context, program Id, now time.Time) (*programScheduleVersion, error) {
	_, head, err := self.catalog.selectProgram(program, self.record.writer.sidecarId, self.vaultId)
	if err != nil {
		return nil, err
	}
	if head == nil || head.body.GetState() != programScheduleStateActive {
		return nil, ErrProgramTemplateNotInstalled
	}
	programs, err := self.store.standingView(ctx, program)
	if err != nil {
		return nil, err
	}
	installs := self.history.templateInstalls(head, programs.versions)
	if len(installs) == 0 || installs[len(installs)-1].outcome != ProgramScheduleCompleted {
		return nil, ErrProgramTemplateNotInstalled
	}
	settings := &self.store.settings
	if !settings.scheduleWindows(head.body) {
		return nil, ErrProgramScheduleRefused
	}
	outcome, err := self.history.permitted(program, now, settings.ScheduleRunDayMaxCount)
	switch {
	case err != nil:
		return nil, err
	case outcome == ProgramScheduleSkippedBusy:
		return nil, ErrProgramTemplateRunBusy
	case outcome != ProgramScheduleRunning:
		return nil, ErrProgramTemplateRunLimit
	}
	return head, nil
}

// Claims one run now for the person whose live control asks, and goes on with it under life, which ends with this
// runner. The answer is the claim. ended hears what the run came to, as for an occurrence of the trigger.
func (self *ProgramScheduler) startPersonal(ctx, life context.Context, program Id, control func(context.Context) error, ended func(ProgramScheduleNotice)) (*programPersonalStart, error) {
	if self == nil || self.Eligible == nil || self.Decision == nil || self.Run == nil || !self.installsTemplates() || ended == nil {
		return nil, ErrProgramScheduleRefused
	}
	scheduleId, result, activation, err := self.claimForPerson(ctx, program, control)
	if err != nil {
		return nil, err
	}
	if self.activity != nil {
		self.activity(1)
	}
	claim := &programPersonalStart{schedule: scheduleId, run: result.RunId}
	go func() {
		if self.activity != nil {
			defer self.activity(-1)
		}
		result, err := self.runClaimed(life, scheduleId, result, activation)
		if life.Err() == nil {
			ended(ProgramScheduleNotice{ScheduleId: scheduleId, Result: *result, Err: err})
		}
	}()
	return claim, nil
}

// Proves the approval and the live control, and writes the claim: again on a fresh read for as long as another entry
// comes between.
func (self *ProgramScheduler) claimForPerson(ctx context.Context, program Id, control func(context.Context) error) (Id, *ProgramScheduleResult, *programScheduleVersion, error) {
	if program == (Id{}) || control == nil {
		return Id{}, nil, nil, ErrProgramScheduleRefused
	}
	var scheduleId Id
	var result *ProgramScheduleResult
	var activation *programScheduleVersion
	err := programScheduleSettle(ctx, func() error {
		var err error
		if scheduleId, err = self.personalSchedule(ctx, program); err != nil {
			return err
		}
		expected, err := self.prepare(ctx, scheduleId)
		if err != nil {
			return err
		}
		// the control is asked outside the writer's lock, last before the claim
		if err := control(ctx); err != nil {
			return err
		}
		result, activation, err = self.claimPersonal(ctx, program, expected)
		return err
	})
	return scheduleId, result, activation, err
}

// The schedule of an installed template that this runner is the designated one of.
func (self *ProgramScheduler) personalSchedule(ctx context.Context, program Id) (Id, error) {
	record, store, err := self.openRunner()
	if err != nil {
		return Id{}, err
	}
	view, err := self.readSettled(ctx, record, store)
	if err != nil {
		return Id{}, err
	}
	head, err := view.personalRun(ctx, program, clockOrReal(self.Clock).Now())
	if err != nil {
		return Id{}, err
	}
	if !bytes.Equal(head.body.GetRunnerSidecarId(), self.RunnerId[:]) {
		return Id{}, ErrProgramScheduleRefused
	}
	return recordIdOf(head.body.GetScheduleId()), nil
}

// Writes the claim on the entry that was just proved, or none where anything came between.
func (self *ProgramScheduler) claimPersonal(ctx context.Context, program, expected Id) (*ProgramScheduleResult, *programScheduleVersion, error) {
	record, store, err := self.openRunner()
	if err != nil {
		return nil, nil, err
	}
	record.programWriteLock.Lock()
	defer record.programWriteLock.Unlock()
	view, err := self.read(ctx, record, store)
	if err != nil {
		return nil, nil, err
	}
	head, err := view.personalRun(ctx, program, clockOrReal(self.Clock).Now())
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(head.body.GetRunnerSidecarId(), self.RunnerId[:]) {
		return nil, nil, ErrProgramScheduleRefused
	}
	if head.entryId != expected {
		return nil, nil, errProgramScheduleMoved
	}
	if self.Standing.runs.of(program) {
		return nil, nil, ErrProgramTemplateRunBusy
	}
	activation, err := view.history.activation(head)
	if err != nil {
		return nil, nil, err
	}
	claim := proto.Clone(head.body).(*protocol.ProgramScheduleBody)
	claim.Replaces = head.entryId.Bytes()
	result := &ProgramScheduleResult{RunId: programPersonalRunId(claim), Due: time.UnixMilli(head.body.GetLastTimeMillis()), Outcome: ProgramScheduleRunning, personal: true}
	if err := view.write(ctx, head, result); err != nil {
		return nil, nil, err
	}
	self.Standing.runs.add(result.RunId, program)
	return result, activation, nil
}

// The one runner an installed template has, from this device's view of its schedule, or why a Run cannot start now.
func (self *ProgramStanding) templateRunner(ctx context.Context, version *ProgramVersion, now time.Time) (Id, error) {
	record, store, err := self.open()
	if err != nil {
		return Id{}, err
	}
	view, err := readProgramScheduleView(ctx, record, store)
	if err != nil {
		return Id{}, err
	}
	head, err := view.personalRun(ctx, version.Program.Id, now)
	if err != nil {
		return Id{}, err
	}
	digest, err := ProgramManifestSha256(version.Program)
	if err != nil {
		return Id{}, err
	}
	if !bytes.Equal(digest[:], head.body.GetManifestSha256()) {
		return Id{}, ErrProgramVersionConflict
	}
	return recordIdOf(head.body.GetRunnerSidecarId()), nil
}
