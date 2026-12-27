//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Each way a scheduled run can end has one reason, and only what a person has
// to change pauses the schedule. The error's own text is in none of them.
func TestProgramScheduleReasons(t *testing.T) {
	refused := func(code string, err error) error {
		return &ProgramRunRefusedError{Code: code, Agent: "synthetic", Message: "synthetic", Err: err}
	}
	ended := func(stopReason string, cause error) error {
		return &programScheduledEnd{stopReason: stopReason, cause: cause}
	}
	quota := func(reason string, budget string) error {
		return ended(HarnessStopError, &InferError{Code: InferErrorInsufficientQuota, Reason: reason, Budget: budget})
	}
	for _, test := range []struct {
		err    error
		reason string
		lasts  bool
	}{
		{err: fmt.Errorf("%w: %w", ErrProgramScheduleRefused, ErrProgramStandingNotCovered), reason: ProgramScheduleReasonApproval, lasts: true},
		{err: ErrProgramNotFound, reason: ProgramScheduleReasonApproval, lasts: true},
		{err: refused(ProgramRunRefusedModel, ErrProgramPlanChoice), reason: ProgramScheduleReasonModel, lasts: true},
		{err: refused(ProgramRunRefusedModel, &InferError{Code: InferErrorModelRefused, Reason: inferRefusedRuleKeyProviderOff}), reason: ProgramScheduleReasonModel, lasts: true},
		{err: refused(ProgramRunRefusedDisclosure, nil), reason: ProgramScheduleReasonModel, lasts: true},
		{err: ended(HarnessStopDisclosureRequired, nil), reason: ProgramScheduleReasonModel, lasts: true},
		{err: ended(HarnessStopError, &InferError{Code: InferErrorPlanNotAllowed}), reason: ProgramScheduleReasonModel, lasts: true},
		{err: ErrScheduledPlanEnded, reason: ProgramScheduleReasonModel, lasts: true},
		{err: refused(ProgramRunRefusedCeilings, ErrComputePolicyUnread), reason: ProgramScheduleReasonUnfinished},
		{err: quota(InferQuotaReasonBudget, ComputeBudgetNameRun), reason: ProgramScheduleReasonBudget, lasts: true},
		{err: ended(HarnessStopCost, nil), reason: ProgramScheduleReasonBudget, lasts: true},
		{err: quota(InferQuotaReasonBalance, ""), reason: ProgramScheduleReasonBalance, lasts: true},
		{err: refused(ProgramRunRefusedInput, nil), reason: ProgramScheduleReasonProgram, lasts: true},
		{err: refused(ProgramRunRefusedTools, errors.New("synthetic")), reason: ProgramScheduleReasonProgram, lasts: true},

		{err: refused(ProgramRunRefusedModel, ErrScheduledKeyEnded), reason: ProgramScheduleReasonModel, lasts: true},
		{err: ErrScheduledKeyUnbounded, reason: ProgramScheduleReasonModel, lasts: true},
		{err: ended(HarnessStopError, &InferError{Code: InferErrorKeyRefused}), reason: ProgramScheduleReasonModel, lasts: true},
		{err: ended(HarnessStopError, &InferError{Code: InferErrorModelUnavailable}), reason: ProgramScheduleReasonModel, lasts: true},
		{err: ended(HarnessStopError, &InferError{Code: InferErrorKeyLimit, Reason: InferKeyLimitReasonProvider}), reason: ProgramScheduleReasonModel, lasts: true},

		{err: ended(HarnessStopError, &InferError{Code: InferErrorKeyLimit, Reason: InferKeyLimitReasonProvider, RetryAtMs: 1}), reason: ProgramScheduleReasonSpendLimit},
		{err: ended(HarnessStopError, &InferError{Code: InferErrorKeyLimit, Reason: InferKeyLimitReasonLimit, RetryAtMs: 1}), reason: ProgramScheduleReasonSpendLimit},
		{err: ErrScheduledKeyLimit, reason: ProgramScheduleReasonSpendLimit},
		{err: ErrScheduledModelAway, reason: ProgramScheduleReasonProvider},
		{err: ended(HarnessStopLostCall, &InferError{Code: InferErrorEngineFailed}), reason: ProgramScheduleReasonUnanswered},
		{err: refused(ProgramRunRefusedModel, ErrProgramScheduleRefused), reason: ProgramScheduleReasonProvider},
		{err: refused(ProgramRunRefusedModel, &InferError{Code: InferErrorModelRefused, Reason: InferRefusedRuleConnection}), reason: ProgramScheduleReasonProvider},
		{err: ended(HarnessStopError, &InferError{Code: InferErrorCapacity}), reason: ProgramScheduleReasonProvider},
		{err: ended(HarnessStopError, &InferError{Code: InferErrorPaused}), reason: ProgramScheduleReasonProvider},
		{err: quota(InferQuotaReasonHeld, ""), reason: ProgramScheduleReasonProvider},
		{err: quota(InferQuotaReasonBudget, ""), reason: ProgramScheduleReasonSpendLimit},
		{err: ErrScheduledPlanLimit, reason: ProgramScheduleReasonPlanLimit},
		{err: ended(string(InferErrorPlanLimit), nil), reason: ProgramScheduleReasonPlanLimit},
		{err: ErrProgramSchedulePausedTimeout, reason: ProgramScheduleReasonUnanswered},
		{err: ended(HarnessStopError, nil), reason: ProgramScheduleReasonUnfinished},
		{err: ended(HarnessStopMaxTurns, nil), reason: ProgramScheduleReasonUnfinished},
		{err: ended(HarnessStopCheckFailed, nil), reason: ProgramScheduleReasonUnfinished},
		{err: ErrProgramScheduledStopped, reason: ProgramScheduleReasonUnfinished},
		{err: context.DeadlineExceeded, reason: ProgramScheduleReasonUnfinished},
		{err: ended(HarnessStopAborted, nil), reason: ProgramScheduleReasonAborted},
	} {
		if reason := programScheduleReasonOf(test.err); reason != test.reason || programScheduleReasonLasts(reason) != test.lasts {
			t.Errorf("%v: %s, lasting %t", test.err, reason, programScheduleReasonLasts(reason))
		}
		if len(test.reason) > programScheduleReasonMaxByteCount {
			t.Errorf("%s is longer than a runner may write", test.reason)
		}
	}
	if err := ended(HarnessStopError, &InferError{Code: InferErrorCapacity}); !errors.Is(err, ErrProgramScheduledStopped) {
		t.Error("an end with its reason is no stopped run", err)
	}
}

// A runner may pause its schedule only with a run that didn't complete and a
// reason. The person's device sets it going again under the same approval, and
// the runner then goes on.
func TestProgramScheduleRunnerPauses(t *testing.T) {
	next := func(previous *programScheduleVersion, change func(body *protocol.ProgramScheduleBody)) *programScheduleVersion {
		body := proto.Clone(previous.body).(*protocol.ProgramScheduleBody)
		body.Replaces = previous.entryId.Bytes()
		change(body)
		return &programScheduleVersion{entryId: NewId(), writer: previous.writer, enclaveWriter: previous.enclaveWriter,
			writtenMillis: previous.writtenMillis + 1, body: body}
	}
	pause := func(body *protocol.ProgramScheduleBody) {
		body.LastOutcome, body.OffReason, body.State = ProgramScheduleStopped, ProgramScheduleReasonModel, programScheduleStatePaused
	}
	catalog, base, claim, done := testProgramRunnerChain()
	pause(done.body)
	resumed := next(done, func(body *protocol.ProgramScheduleBody) { body.State, body.OffReason = programScheduleStateActive, "" })
	resumed.writer, resumed.enclaveWriter = base.writer, false
	again := next(resumed, func(body *protocol.ProgramScheduleBody) {
		body.LastOutcome, body.LastRunId, body.LastTimeMillis = ProgramScheduleRunning, NewId().Bytes(), body.LastTimeMillis+10
	})
	again.writer, again.enclaveWriter = claim.writer, true
	failed := next(again, func(body *protocol.ProgramScheduleBody) {
		body.LastOutcome, body.OffReason = ProgramScheduleStopped, ProgramScheduleReasonProvider
	})
	catalog.versions = append(catalog.versions, resumed, again, failed)
	history, err := catalog.history()
	if err != nil {
		t.Fatal(err)
	}
	if failure := history.failure(done); failure == nil || !failure.first || failure.reason != ProgramScheduleReasonModel || failure.due != claim.body.GetLastTimeMillis() {
		t.Fatalf("the pause: %+v", failure)
	}
	if failure := history.failure(resumed); failure != nil {
		t.Fatalf("a schedule set going again still fails: %+v", failure)
	}
	if failure := history.failure(failed); failure == nil || !failure.first || failure.due != again.body.GetLastTimeMillis() {
		t.Fatalf("the first failure after it: %+v", failure)
	}
	if activation, err := history.activation(failed); err != nil || activation != base {
		t.Fatal("the approval's first version", activation, err)
	}
	for name, change := range map[string]func(claim, done *protocol.ProgramScheduleBody){
		"pause without a reason": func(claim, done *protocol.ProgramScheduleBody) {
			pause(done)
			done.OffReason = ""
		},
		"pause after a completed run": func(claim, done *protocol.ProgramScheduleBody) {
			pause(done)
			done.LastOutcome = ProgramScheduleCompleted
		},
		"reason of a completed run": func(claim, done *protocol.ProgramScheduleBody) { done.OffReason = ProgramScheduleReasonModel },
		"reason of a claim":         func(claim, done *protocol.ProgramScheduleBody) { claim.OffReason = ProgramScheduleReasonModel },
		"off with a reason": func(claim, done *protocol.ProgramScheduleBody) {
			pause(done)
			done.State = programScheduleStateOff
		},
		"long reason": func(claim, done *protocol.ProgramScheduleBody) {
			pause(done)
			done.OffReason = strings.Repeat("a", programScheduleReasonMaxByteCount+1)
		},
	} {
		catalog, _, claim, done := testProgramRunnerChain()
		change(claim.body, done.body)
		if _, err := catalog.history(); !errors.Is(err, ErrProgramStandingHistoryUnproved) {
			t.Errorf("%s accepted, error %v", name, err)
		}
	}
}

// A schedule's failure is told without an opt-in, once, and settled as any
// notice is. A member who opted in and heard of the run itself hears it once.
func TestProgramFinishTellsOfSchedules(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	store := instance.Store(&testNetworkId)
	notifier := newProgramFinishNotifier(func() SidecarStore { return store }, func() (Id, error) { return testNetworkId, nil },
		DefaultProgramSettings(), NewNoopLogger())
	heard := []*ProgramFinishNotice{}
	remove, err := notifier.AddListener(func(notice *ProgramFinishNotice) { heard = append(heard, notice) })
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	programId, runId := NewId(), NewId()
	for range 2 {
		if err := notifier.TellSchedule(programId, runId, ProgramFinishReasonScheduleFailed); err != nil {
			t.Fatal(err)
		}
	}
	pending, err := notifier.Pending()
	if err != nil || len(heard) != 1 || len(pending) != 1 || *pending[0] != *heard[0] ||
		*pending[0] != (ProgramFinishNotice{ProgramId: programId, RunId: runId, Reason: ProgramFinishReasonScheduleFailed}) {
		t.Fatalf("heard %+v, pending %+v, %v", heard, pending, err)
	}
	if err := notifier.Acknowledge(pending[0]); err != nil {
		t.Fatal(err)
	}
	if err := notifier.TellSchedule(programId, runId, ProgramFinishReasonScheduleFailed); err != nil {
		t.Fatal(err)
	}
	if pending, err := notifier.Pending(); err != nil || len(heard) != 1 || len(pending) != 0 {
		t.Fatalf("told again: %+v, %+v, %v", heard, pending, err)
	}
	if err := notifier.TellSchedule(programId, runId, ProgramFinishReasonFailed); !errors.Is(err, ErrProgramInvalid) {
		t.Fatal("a run's own notice went without the opt-in", err)
	}

	local, memberId, err := notifier.local()
	if err != nil {
		t.Fatal(err)
	}
	if err := notifier.SetNotify(programId, true); err != nil {
		t.Fatal(err)
	}
	run := programFinishRun{memberId: memberId, programId: programId, runId: NewId(), entryAgentId: NewId()}
	if notice, err := local.observeTerminal(run, AgentWorkOutcomeFailed); err != nil || notice == nil {
		t.Fatal(notice, err)
	}
	if notice, err := local.observeSchedule(programId, run.runId, programFinishScheduleFailed); err != nil || notice != nil {
		t.Fatal("one failed run told twice", notice, err)
	}
	run.runId = NewId()
	if notice, err := local.observeSchedule(programId, run.runId, programFinishSchedulePaused); err != nil || notice == nil {
		t.Fatal(notice, err)
	}
	if notice, err := local.observeTerminal(run, AgentWorkOutcomeFailed); err != nil || notice != nil {
		t.Fatal("one paused run told twice", notice, err)
	}
}
