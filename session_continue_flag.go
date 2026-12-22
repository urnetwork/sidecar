//go:build !ios_extension && !sidecar_http

// A continuation or fork keeps §27.8's run_flagged: once an ask or the person's decline ended automatic approvals in a
// run, every continuation and fork of it asks too, wherever it starts and whichever node it takes, so an agent cannot
// win back the classifier by forking from before the ask.
//
//	here       a run with a file in this device's run store: its flag (RunStore.AutoFlagged)
//	elsewhere  a run another of the member's devices wrote: its auto_verdict entries in the vault, an ask that ended
//	           automatic approvals flagging it as it did there, and the person's decline of one of its requests
//
// The path's every run counts, a continued run's own source among them. What does not read counts as flagged, which
// only asks the person. So does a path cut above a node not held here, since the run it goes on in is not known,
// unless the cut is in a run with a file here, which took the flag of every run above it when it started.

package sidecar

import (
	"errors"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// Whether automatic approvals ended in a run that work's path takes a node of, or may have where the path is cut (see
// the file comment).
func (self *SessionContinue) autoFlagged(work *sessionContinueWork) bool {
	elsewhere := map[Id]bool{}
	for i, node := range work.path {
		if elsewhere[node.runId] {
			continue
		}
		flagged, err := self.harness.runs.AutoFlagged(node.runId)
		switch {
		case errors.Is(err, ErrSidecarStoreAbsent):
			if i == 0 && work.plan.Cut {
				return true
			}
			elsewhere[node.runId] = true
		case err != nil || flagged:
			return true
		}
	}
	return 0 < len(elsewhere) && self.recordAutoFlagged(elsewhere)
}

// Whether the member's vault, as the plan just synced it, shows one of runs flagged.
func (self *SessionContinue) recordAutoFlagged(runs map[Id]bool) bool {
	logId, err := self.reader.VaultId()
	if err != nil {
		return true
	}
	reader := self.reader.record.Reader()
	if reader == nil {
		return true
	}
	if _, complete := reader.Streams(logId); !complete {
		return true
	}
	entries, _ := reader.EntriesOfKinds(logId, 0, RecordKindAutoVerdict, RecordKindApproval, RecordKindApprovalDecision)
	approvalIds := map[Id]bool{}
	declinedIds := []Id{}
	for _, entry := range entries {
		ofRun := entry.Header != nil && runs[recordIdOf(entry.Header.Header.GetRunId())]
		read := entry.Body != nil && !entry.BodyInvalid
		switch entry.Kind() {
		case RecordKindAutoVerdict:
			if !ofRun {
				continue
			}
			if !read {
				return true
			}
			verdict, err := ParseSafetyVerdictEntry(entry.Body, nil)
			if err != nil || safetyVerdictFlagsRun(verdict.Body) {
				return true
			}
		case RecordKindApproval:
			if !read {
				if ofRun {
					return true
				}
				continue
			}
			request, err := ParseStoredApprovalRequest(entry.Body)
			if err == nil && runs[recordIdOf(request.Request.GetRunId())] {
				approvalIds[recordIdOf(request.Request.GetApprovalId())] = true
			}
		case RecordKindApprovalDecision:
			if !read {
				continue
			}
			decision, err := ParseStoredApprovalDecision(entry.Body)
			if err == nil && protocol.ApprovalVerdict(decision.Decision.GetDecision()) == protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY {
				declinedIds = append(declinedIds, recordIdOf(decision.Decision.GetApprovalId()))
			}
		}
	}
	// a decision may read before its request, which another stream holds
	return slices.ContainsFunc(declinedIds, func(approvalId Id) bool { return approvalIds[approvalId] })
}

// Whether a journaled verdict ended automatic approvals in its run (QD-1465): an ask over the run's content or its
// action, and never one that says only that the check could not decide then.
func safetyVerdictFlagsRun(body *protocol.AutoVerdictBody) bool {
	if SafetyVerdictKind(body.GetVerdict()) != SafetyVerdictAsk {
		return false
	}
	switch SafetyReason(body.GetReason()) {
	case SafetyReasonInjection, SafetyReasonHiddenText, SafetyReasonInputsUnknown, SafetyReasonRunFlagged:
		return true
	case SafetyReasonRule:
		return slices.ContainsFunc(body.GetRules(), func(rule uint32) bool {
			switch SafetyRule(rule) {
			case SafetyRuleNewDestination, SafetyRuleAudience, SafetyRuleFlaggedUrl, SafetyRuleUntrustedTarget:
				return true
			}
			return false
		})
	}
	return false
}
