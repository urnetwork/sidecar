//go:build !ios_extension && !sidecar_http

// Why a scheduled run didn't complete, and what follows from it (§29.10; owner
// decision 1256). A failure ends that time only: the time is never tried
// again, and the next one still runs. A failure that stays until a person
// changes something pauses the schedule instead, so that it doesn't fail, and
// cost money, at every time. The reason stands in kind 59's off_reason beside
// the outcome, which every device of the member's reads.
package sidecar

import (
	"errors"

	"github.com/urnetwork/sidecar/protocol"
)

// off_reason's values.
const (
	// These stay until a person changes something: the schedule pauses.

	// The program changed since the person allowed the schedule, is gone or no
	// longer trusted, or the approval no longer covers what would start.
	ProgramScheduleReasonApproval = "approval"
	// The model may not be used: no access, a key or a plan that is gone, a
	// disclosure nobody acknowledged, or a model that isn't on the device.
	ProgramScheduleReasonModel = "model"
	// The program's own budget for a run is used up. A month's reads as spend_limit, since the next month ends it.
	ProgramScheduleReasonBudget = "budget"
	// The network can't pay.
	ProgramScheduleReasonBalance = "balance"
	// The program can't start as it is: an input, a tool or a profile.
	ProgramScheduleReasonProgram = "program"

	// These may be over at the next time: it stays armed.

	// The model's provider didn't take the call, or its engine failed.
	ProgramScheduleReasonProvider = "provider"
	// The plan reached its limit, which resets.
	ProgramScheduleReasonPlanLimit = "plan_limit"
	// The person's own spending limits left no room, a provider key's among them.
	ProgramScheduleReasonSpendLimit = "spend_limit"
	// Nobody answered what the run asked within the pause limit.
	ProgramScheduleReasonUnanswered = "unanswered"
	// Anything else: an error, a limit of turns, a check that didn't pass.
	ProgramScheduleReasonUnfinished = "unfinished"

	// The run was stopped on purpose, which is no failure.
	ProgramScheduleReasonAborted = "aborted"
)

// The longest off_reason that a runner may write. A later version's reason is
// read as any other failure's.
const programScheduleReasonMaxByteCount = 32

// Whether the reason stays until a person changes something.
func programScheduleReasonLasts(reason string) bool {
	switch reason {
	case ProgramScheduleReasonApproval, ProgramScheduleReasonModel, ProgramScheduleReasonBudget,
		ProgramScheduleReasonBalance, ProgramScheduleReasonProgram:
		return true
	}
	return false
}

// The end of an agent of a scheduled run that didn't complete. It is
// ErrProgramScheduledStopped, with why.
type programScheduledEnd struct {
	stopReason string
	// what ended it, where that was an error with more to say than its text
	cause error
}

// Says that the scheduled run stopped, and why.
func (self *programScheduledEnd) Error() string {
	return ErrProgramScheduledStopped.Error() + ": " + self.stopReason
}

// Matches ErrProgramScheduledStopped.
func (self *programScheduledEnd) Is(target error) bool {
	return target == ErrProgramScheduledStopped
}

// The underlying cause.
func (self *programScheduledEnd) Unwrap() error {
	return self.cause
}

// The off_reason for what a scheduled run ended with. The error's text is
// never read, and never kept.
func programScheduleReasonOf(err error) string {
	if errors.Is(err, ErrProgramSchedulePausedTimeout) {
		return ProgramScheduleReasonUnanswered
	}
	if errors.Is(err, ErrScheduledPlanLimit) {
		return ProgramScheduleReasonPlanLimit
	}
	if errors.Is(err, ErrScheduledPlanEnded) || errors.Is(err, ErrScheduledPlanBackground) || errors.Is(err, ErrPlanNotConnected) || errors.Is(err, ErrProgramPlanChoice) ||
		errors.Is(err, ErrScheduledKeyEnded) || errors.Is(err, ErrScheduledKeyUnbounded) {
		return ProgramScheduleReasonModel
	}
	if errors.Is(err, ErrScheduledKeyLimit) {
		return ProgramScheduleReasonSpendLimit
	}
	if errors.Is(err, ErrScheduledModelAway) {
		return ProgramScheduleReasonProvider
	}
	if errors.Is(err, ErrProgramStandingNotCovered) || errors.Is(err, ErrProgramNotFound) {
		return ProgramScheduleReasonApproval
	}
	var end *programScheduledEnd
	if errors.As(err, &end) {
		switch end.stopReason {
		case HarnessStopAborted:
			return ProgramScheduleReasonAborted
		case HarnessStopDisclosureRequired:
			return ProgramScheduleReasonModel
		case HarnessStopCost:
			return ProgramScheduleReasonBudget
		case string(InferErrorPlanLimit):
			return ProgramScheduleReasonPlanLimit
		case HarnessStopLostCall:
			// it asked whether to make the call again, and nobody said
			return ProgramScheduleReasonUnanswered
		}
	}
	var failure *InferError
	if errors.As(err, &failure) {
		return programScheduleInferReason(failure)
	}
	var refused *ProgramRunRefusedError
	if errors.As(err, &refused) {
		switch refused.Code {
		case ProgramRunRefusedModel:
			// with nothing that says why, it isn't known to stay
			return ProgramScheduleReasonProvider
		case ProgramRunRefusedDisclosure:
			return ProgramScheduleReasonModel
		case ProgramRunRefusedCeilings:
			// nothing started, and the next time may read them
			return ProgramScheduleReasonUnfinished
		}
		return ProgramScheduleReasonProgram
	}
	return ProgramScheduleReasonUnfinished
}

// Whether err says only that the model can't be reached now, which the next
// time may find changed.
func programScheduleModelAway(err error) bool {
	var failure *InferError
	return errors.As(err, &failure) && programScheduleInferReason(failure) == ProgramScheduleReasonProvider
}

// The off_reason for a call to a model that was refused or failed.
func programScheduleInferReason(failure *InferError) string {
	switch failure.Code {
	case InferErrorPlanNotAllowed, InferErrorHarnessModel, InferErrorServiceModel, InferErrorDisclosureRequired,
		InferErrorKeyRefused, InferErrorKeyRegion, InferErrorModelUnavailable:
		return ProgramScheduleReasonModel
	case InferErrorKeyLimit:
		if failure.Reason == InferKeyLimitReasonProvider && failure.RetryAtMs == 0 {
			// the account there has no money left
			return ProgramScheduleReasonModel
		}
		return ProgramScheduleReasonSpendLimit
	case InferErrorModelRefused:
		switch failure.Reason {
		case InferRefusedRuleConnection, InferRefusedRuleSource, inferRefusedRuleSelectionChanged,
			inferRefusedRuleModelEgress, inferRefusedRuleKeyUnread, inferRefusedRuleKeyAddress:
			// what the device needed didn't answer
			return ProgramScheduleReasonProvider
		}
		return ProgramScheduleReasonModel
	case InferErrorPlanLimit:
		return ProgramScheduleReasonPlanLimit
	case InferErrorInsufficientQuota:
		switch {
		case failure.Reason == InferQuotaReasonBalance:
			return ProgramScheduleReasonBalance
		case failure.Reason == InferQuotaReasonBudget && failure.Budget == ComputeBudgetNameRun:
			return ProgramScheduleReasonBudget
		case failure.Reason == InferQuotaReasonBudget:
			return ProgramScheduleReasonSpendLimit
		}
		return ProgramScheduleReasonProvider
	case InferErrorTeeUnverified, InferErrorCapacity, InferErrorPaused, InferErrorEgressUnavailable, InferErrorEngineFailed:
		return ProgramScheduleReasonProvider
	}
	return ProgramScheduleReasonUnfinished
}

// Whether a version records a run that failed. A run stopped on purpose, one
// that ended with its process, and a skipped time are no failures.
func programScheduleFailed(body *protocol.ProgramScheduleBody) bool {
	switch body.GetLastOutcome() {
	case ProgramScheduleStopped, ProgramScheduleStoppedPlanLimit, ProgramScheduleStoppedPlanEnded, ProgramSchedulePausedTimeout:
		return body.GetOffReason() != "" && body.GetOffReason() != ProgramScheduleReasonAborted
	}
	return false
}

// A failure that a schedule's head records.
type programScheduleFailure struct {
	run    Id
	due    int64
	reason string
	// the first since a run that completed, or since a person last set the schedule
	first bool
}

// The failure that head records, nil for none. One that a person has since
// answered, by setting the schedule again, is none.
func (self *programScheduleHistory) failure(head *programScheduleVersion) *programScheduleFailure {
	if head == nil || !programScheduleFailed(head.body) {
		return nil
	}
	failure := &programScheduleFailure{run: recordIdOf(head.body.GetLastRunId()), due: head.body.GetLastTimeMillis(),
		reason: head.body.GetOffReason(), first: true}
	claimed := false
	for v := head; v != nil; v = self.entries[recordIdOf(v.body.GetReplaces())] {
		body := v.body
		if string(body.GetApprovalId()) != string(head.body.GetApprovalId()) {
			break
		}
		if !claimed {
			// a time that passed while the run worked is later than the run's own
			if body.GetLastOutcome() == ProgramScheduleRunning && recordIdOf(body.GetLastRunId()) == failure.run {
				failure.due, claimed = body.GetLastTimeMillis(), true
			}
			continue
		}
		if body.GetState() == programScheduleStatePaused || body.GetLastOutcome() == ProgramScheduleCompleted {
			break
		}
		if programScheduleFailed(body) {
			failure.first = false
			break
		}
	}
	return failure
}
