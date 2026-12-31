//go:build !ios_extension && !sidecar_http

// What is known of whether a call that waited did something outward, as it ends without a result (DESIGN-COMPUTE §24.7). The agent hears
// that its call "did not run" only where nothing of it can have happened. An act that may have been done stays open (harness_act_mark.go),
// so that a standing permission doesn't do it a second time.

package sidecar

import (
	"bytes"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// How far a call that waited has come, each value weightier than the one before it.
type harnessParkedEffect int

const (
	// no use of an approval was reserved for it, or it is on record that the use did nothing
	harnessParkedNotDone harnessParkedEffect = iota
	// one thing that it does was done, and it waited on another approval for the rest
	harnessParkedPartDone
	// it is on record that it was done
	harnessParkedDone
	// it began, and nothing says how it ended
	harnessParkedMayBeDone
)

const (
	harnessParkedPartDoneWords   = "a part of it that was approved before was done; for the rest: "
	harnessParkedDoneText        = "what was approved was done, as the approval's record says, and only its result is lost. Make it again only if a second one is meant"
	harnessParkedDoneFailedWords = "what was approved was done, and then the call ended with an error: "
	harnessParkedMayBeDoneText   = "it began, and nothing says whether it took effect. Look whether it did before you make it again"
	harnessParkedCauseWords      = ". It ended with an error: "
)

// How the call of entry stands, by the acts that it began and by its request.
func (self *harnessParkedCalls) effectOf(entry *harnessParkedCall) harnessParkedEffect {
	self.stateLock.Lock()
	approvalId, action, shared := entry.view.ApprovalId, entry.action, entry.shared
	self.stateLock.Unlock()
	effect := harnessParkedNotDone
	for _, act := range entry.agent.run.openActs.begunBy(entry.toolCall.Id) {
		found := harnessParkedMayBeDone
		if act.approvalId != (Id{}) {
			found = self.effectUnder(act.approvalId, act.sha256)
		} else if act.isDone() {
			found = harnessParkedDone
		}
		if found == harnessParkedDone && act.approvalId != approvalId {
			found = harnessParkedPartDone
		}
		effect = max(effect, found)
	}
	// a shared request says what came of another call's act
	if approvalId != (Id{}) && !shared && self.harness.approvals != nil {
		// an act that is settled is not among them, and its request still says what came of it
		payloadSha256 := []byte(nil)
		if action != nil {
			sha256 := action.PayloadSha256()
			payloadSha256 = sha256[:]
		}
		effect = max(effect, self.effectUnder(approvalId, payloadSha256))
	}
	return effect
}

// What the approval's record says of the action with these bytes, nil for whichever it was.
func (self *harnessParkedCalls) effectUnder(approvalId Id, payloadSha256 []byte) harnessParkedEffect {
	if self.harness.approvals == nil {
		return harnessParkedMayBeDone
	}
	if approvals, says := self.harness.approvals.(harnessApprovalActions); says {
		outcome, err := approvals.UsedFor(approvalId, payloadSha256)
		switch {
		case err != nil:
			return harnessParkedMayBeDone
		case outcome == "" || outcome == ApprovalOutcomeNotDone:
			return harnessParkedNotDone
		case outcome == ApprovalOutcomeDone:
			return harnessParkedDone
		}
		return harnessParkedMayBeDone
	}
	if status, err := self.harness.approvals.Status(approvalId); err != nil || 0 < status.UsedCount {
		return harnessParkedMayBeDone
	}
	return harnessParkedNotDone
}

// The standing outcome of the approval's use by the action with these bytes, "" where none was reserved. An approval of one use is looked
// at whole, since a use may be of an action that its request only gives the template of.
func (self *harnessGateApprovals) UsedFor(approvalId Id, payloadSha256 []byte) (ApprovalOutcomeState, error) {
	status, err := self.Status(approvalId)
	if err != nil {
		return "", err
	}
	state, err := self.gate.args.Ledger.State(approvalId)
	if err != nil {
		return "", err
	}
	found := ApprovalOutcomeState("")
	for _, reserve := range state.Reserves {
		if 1 < status.Uses && len(payloadSha256) != 0 && !bytes.Equal(reserve.PayloadSha256, payloadSha256) {
			continue
		}
		outcome := state.Outcome(reserve.ActionId)
		if outcome == nil || !outcome.State.final() {
			return ApprovalOutcomeUncertain, nil
		}
		if found != ApprovalOutcomeDone {
			found = outcome.State
		}
	}
	return found, nil
}

// The acts of this run that its call of callId began and that aren't settled. One whose effect has answered in this process is known to
// be done, unless it ended uncertain.
func (self *harnessOpenActs) begunBy(callId string) []*harnessOpenAct {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	begun := []*harnessOpenAct{}
	// those of this process first: one may stand among the open ones too
	for _, act := range slices.Concat(self.unrecorded, self.acts) {
		if callId == "" || act.call != callId || act.runId != (Id{}) || act.childRunId != (Id{}) || act.deviceId != (Id{}) ||
			slices.ContainsFunc(begun, func(held *harnessOpenAct) bool { return held.id == act.id }) {
			continue
		}
		copied := *act
		if copied.evidence == protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT && !copied.isUnderWay &&
			slices.Contains(self.unrecorded, act) {
			copied.evidence = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DONE
		}
		begun = append(begun, &copied)
	}
	return begun
}
