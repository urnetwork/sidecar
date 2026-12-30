//go:build !ios_extension && !sidecar_http

// A signed runner may advance the result of an existing schedule.
// The approval, its exact terms, its narrower scope and its state all
// remain those written by the member's device.
package sidecar

import (
	"bytes"
	"cmp"
	"crypto/sha256"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A runner may claim one new occurrence, skip one, or finish its own
// claimed run. A skipped occurrence retains a possible running id. A
// claim that leaves the time alone is a person's Run or it is refused. A run
// that didn't complete says why, and may pause the schedule with that
// (program_schedule_failure.go). Only a person sets it going again.
func programRunnerTransition(runner Id, previous *programScheduleVersion, body *protocol.ProgramScheduleBody) bool {
	if runner == (Id{}) || previous == nil || previous.entryId == (Id{}) || previous.body == nil || body == nil ||
		!bytes.Equal(body.GetRunnerSidecarId(), runner[:]) || !bytes.Equal(body.GetReplaces(), previous.entryId[:]) ||
		previous.body.GetState() != programScheduleStateActive || len(body.GetApprovalId()) != len(Id{}) || recordIdOf(body.GetApprovalId()) == (Id{}) ||
		len(body.GetManifestSha256()) != sha256.Size || body.GetLastTimeMillis() <= 0 || body.GetLastTimeMillis() < previous.body.GetLastTimeMillis() {
		return false
	}
	expected := proto.Clone(previous.body).(*protocol.ProgramScheduleBody)
	expected.Replaces = previous.entryId.Bytes()
	expected.LastTimeMillis = body.GetLastTimeMillis()
	expected.LastRunId = body.GetLastRunId()
	expected.LastOutcome = body.GetLastOutcome()
	expected.LastResultJson = body.GetLastResultJson()
	expected.OffReason = ""
	switch body.GetLastOutcome() {
	case ProgramScheduleStopped, ProgramScheduleStoppedPlanLimit, ProgramScheduleStoppedPlanEnded, ProgramSchedulePausedTimeout:
		if len(body.GetOffReason()) > programScheduleReasonMaxByteCount {
			return false
		}
		expected.OffReason = body.GetOffReason()
		if body.GetOffReason() != "" && body.GetState() == programScheduleStatePaused {
			expected.State = programScheduleStatePaused
		}
	}
	if !programResultFollows(previous.body, body) || !proto.Equal(expected, body) {
		return false
	}
	advanced := body.GetLastTimeMillis() > previous.body.GetLastTimeMillis()
	same := bytes.Equal(body.GetLastRunId(), previous.body.GetLastRunId())
	valid := len(body.GetLastRunId()) == len(Id{}) && recordIdOf(body.GetLastRunId()) != (Id{})
	switch body.GetLastOutcome() {
	case ProgramScheduleRunning:
		return valid && !same && (advanced || programPersonalClaim(previous.body, body))
	case ProgramScheduleSkippedBusy, ProgramScheduleSkippedLate, ProgramScheduleSkippedLimit:
		return advanced && same
	case ProgramScheduleCompleted, ProgramScheduleStopped, ProgramScheduleStoppedPlanLimit, ProgramScheduleStoppedPlanEnded, ProgramScheduleInterrupted, ProgramSchedulePausedTimeout:
		return same && valid
	default:
		return false
	}
}

// Whether version is what its schedule's runner wrote after previous. A run that was turned off still gets its end.
func programRunnerWrote(previous, version *programScheduleVersion) bool {
	if previous.body.GetState() == version.body.GetState() && version.body.GetState() != programScheduleStateActive {
		was, is := *previous, proto.Clone(version.body).(*protocol.ProgramScheduleBody)
		was.body = proto.Clone(previous.body).(*protocol.ProgramScheduleBody)
		was.body.State, is.State = programScheduleStateActive, programScheduleStateActive
		return programRunnerTransition(version.writer, &was, is)
	}
	return programRunnerTransition(version.writer, previous, version.body)
}

// Walk from oldest to newest after the chain check. Each runner row
// belongs to this activation and every finish follows its own claim.
// Ordinary edits can copy a result but cannot introduce an enclave's
// permission or settle a different runner's work. A run that its person's
// new approval found going is still its runner's to end, where that
// approval names the same runner, and nobody else's.
func programCheckRunnerWriters(chain []*programScheduleVersion) bool {
	var previous *programScheduleVersion
	var activation *programScheduleVersion
	var active *programScheduleVersion
	// a claim that was going as its approval was replaced
	var carried *programScheduleVersion
	for i := len(chain) - 1; i >= 0; i-- {
		next := chain[i]
		body := next.body
		if previous == nil && len(body.GetLastResultJson()) != 0 || previous != nil && !programResultFollows(previous.body, body) {
			return false
		}
		if previous == nil || !bytes.Equal(body.GetApprovalId(), previous.body.GetApprovalId()) {
			activation = next
			if active != nil {
				carried = active
			}
			active = nil
			if carried != nil && (!bytes.Equal(body.GetRunnerSidecarId(), carried.writer[:]) || !bytes.Equal(body.GetLastRunId(), carried.body.GetLastRunId())) {
				carried = nil
			}
		}
		if next.enclaveWriter {
			if activation == next || activation.enclaveWriter || len(activation.actionId) != sha256.Size || len(next.actionId) != 0 ||
				!programRunnerTransition(next.writer, previous, body) {
				return false
			}
			switch body.GetLastOutcome() {
			case ProgramScheduleRunning:
				if active != nil {
					return false
				}
				active, carried = next, nil
			case ProgramScheduleCompleted, ProgramScheduleStopped, ProgramScheduleStoppedPlanLimit, ProgramScheduleStoppedPlanEnded, ProgramScheduleInterrupted, ProgramSchedulePausedTimeout:
				claim := cmp.Or(active, carried)
				if claim == nil || claim.writer != next.writer || !bytes.Equal(body.GetLastRunId(), claim.body.GetLastRunId()) {
					return false
				}
				if programPersonalRun(claim.body) && body.GetLastTimeMillis() != previous.body.GetLastTimeMillis() {
					// a person's Run never consumes an occurrence of the trigger
					return false
				}
				active, carried = nil, nil
			}
		}
		previous = next
	}
	return true
}

// A skipped wake does not end the work in progress. Follow only
// copies and skips naming the same approval, runner and last run.
// A different claim, a finished run or a different writer stops it.
func (self *programScheduleHistory) running(head *programScheduleVersion, runner, run Id) bool {
	if head == nil || runner == (Id{}) || run == (Id{}) {
		return false
	}
	for v := head; v != nil; v = self.entries[recordIdOf(v.body.GetReplaces())] {
		body := v.body
		if body.GetState() != programScheduleStateActive || !bytes.Equal(body.GetRunnerSidecarId(), runner[:]) ||
			!bytes.Equal(body.GetApprovalId(), head.body.GetApprovalId()) || !bytes.Equal(body.GetLastRunId(), run[:]) {
			return false
		}
		previous := self.entries[recordIdOf(body.GetReplaces())]
		if previous == nil || !bytes.Equal(body.GetApprovalId(), previous.body.GetApprovalId()) {
			return false
		}
		if body.GetLastOutcome() == previous.body.GetLastOutcome() && bytes.Equal(body.GetLastRunId(), previous.body.GetLastRunId()) &&
			body.GetLastTimeMillis() == previous.body.GetLastTimeMillis() {
			continue
		}
		if v.writer != runner {
			return false
		}
		switch body.GetLastOutcome() {
		case ProgramScheduleRunning:
			return true
		case ProgramScheduleSkippedBusy, ProgramScheduleSkippedLimit, ProgramScheduleSkippedLate:
			continue
		default:
			return false
		}
	}
	return false
}
