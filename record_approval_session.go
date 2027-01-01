//go:build !ios_extension

// A person's yes that holds for the rest of a session (DESIGN-COMPUTE §23.9; owner decision 1709), as the ledger of the
// device that asks has it. An action asks for one by naming first_in_session in field 70, which its card then says in words,
// so nothing is kept for it beside the approval itself:
//
//	given   a request that asked for the same yes (ApprovalSessionYes) is approved, or was used. Every decision on it is a
//	        person's own, on their device, with its presence check or with this computer's unlock, and none leaves out a part
//	        of what the card showed: whoever left something out did not give a free hand
//	never   by the automatic check, a harness's prompt, an MCP client's among them, or a schedule's standing approval: the
//	        gate asks none of them for such an action, and no reader takes their decision on it (approvalPersonAloneOn)
//	open    a request that asked for it still waits: nobody files a second one beside it. Whoever comes meanwhile answers
//	        *ApprovalPendingError with that request, Shared, and presents its action again once it is decided. The filing lock
//	        holds between the look and the filing, so two agents that ask at once share one card too
//	a no    refuses the action it was asked for, and gives nothing: the next one may ask
//	gone    with the approval's file (ApprovalFileRetention), or where the person cancelled it before its use: asked anew
//
// Safe for concurrent use: what is read here is the ledger's and the inbox's.

package sidecar

import (
	"errors"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// The person said yes for this session already: the action no longer names first_in_session, and is built again without it.
var ErrApprovalSessionYes = errors.New("approval: the person already said yes for this session")

// Whether action asks for a yes that holds for the rest of its session.
func approvalAsksSessionYes(action *protocol.CanonicalAction) bool {
	return agentMailSessionOffered(action) || SidecarActionKind(action.GetKind()) == SidecarActionCalendarWrite &&
		slices.Contains(action.GetAuto().GetRules(), approvalComputeAutoRuleFirstInSession)
}

// Whether the person alone decides on action, by their own act on a device, by presence or by this computer's unlock.
func approvalPersonAloneOn(action *protocol.CanonicalAction) bool {
	return approvalPersonAlone(SidecarActionKind(action.GetKind())) || agentMailAction(action) || approvalAsksSessionYes(action)
}

// Whether every decision kept on request is a person's own yes to all that it showed.
func approvalWholeYes(state *ApprovalLedgerState, request *StoredApprovalRequest) bool {
	approves, denied := approvalKeptDecisions(state)
	eventCount := len(request.Action.Action.GetCalendarEvents())
	return !denied && 0 < len(approves) && !slices.ContainsFunc(approves, func(kept *approvalKeptDecision) bool {
		selected := slices.Clone(kept.decision.Decision.GetSelected())
		if agentMailAction(request.Action.Action) {
			return !approvalPersonDecision(kept.decision) || len(selected) != 1 || selected[0] != 0
		}
		slices.Sort(selected)
		return !approvalPersonDecision(kept.decision) || len(slices.Compact(selected)) != eventCount
	})
}

// Whether the yes that yes describes is given, and else the request that still waits for it, the zero Id for none.
func (self *ApprovalInbox) sessionYes(kind SidecarActionKind, yes ApprovalSessionYes) (given bool, openId Id) {
	now := self.args.Clock.Now()
	for _, request := range self.requestsOf(kind) {
		if !(approvalAsksSessionYes(request.Action.Action) || agentMailAction(request.Action.Action)) || !yes.AsksSame(recordIdOf(request.Request.GetRunId()), request.Action.Action) {
			continue
		}
		approvalId := request.ApprovalId()
		state, err := self.args.Ledger.State(approvalId)
		if err != nil {
			// a file that does not read gives nothing (D-CORE-15)
			self.log.Warningf("[approval]approval %s does not read: %s", approvalId, err)
			continue
		}
		switch self.statusOf(state, request, now).State {
		case ApprovalStatusApproved, ApprovalStatusSpent, ApprovalStatusUncertain:
			if mail, ok := yes.(*mailAgentSend); ok && (!mail.offer || request.Request.GetTainted()) {
				continue
			}
			if approvalAsksSessionYes(request.Action.Action) && state.Cancel == nil && !self.logCancelled(approvalId) && approvalWholeYes(state, request) {
				return true, Id{}
			}
		case ApprovalStatusPending:
			if openId == (Id{}) {
				openId = approvalId
			}
		}
	}
	return false, openId
}

// What stands in the way of filing a request for action, nil for nothing: the yes given meanwhile, or the request of the
// same session that still waits for it. Under the filing lock.
func (self *ApprovalInbox) sessionYesStands(action *SidecarAction, stored *StoredCanonicalAction) error {
	if action.SessionYes == nil || !(approvalAsksSessionYes(stored.Action) || agentMailAction(stored.Action)) {
		return nil
	}
	given, openId := self.sessionYes(action.Kind, action.SessionYes)
	switch {
	case given:
		return ErrApprovalSessionYes
	case openId != (Id{}):
		return &ApprovalPendingError{ApprovalId: openId, Shared: true}
	}
	return nil
}
