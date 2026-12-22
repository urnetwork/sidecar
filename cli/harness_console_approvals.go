// The approvals of a run in the console's Needs you pill (DESIGN-UI.md CN6). Each shows the whole action as the daemon
// built it. Where this device may decide it, Deny and Approve stand under it and Enter answers, as ur approve does on the
// terminal; elsewhere it says where to. One that comes in while the person types counts in the pill and takes over
// nothing, so no key meant for the prompt can answer it.
package main

import (
	"context"
	"slices"
	"strconv"
	"strings"

	"github.com/urnetwork/sidecar"
)

// The subject of an approval's pill and rows, before its id.
const urHarnessApprovalSubject = "approval:"

// One approval that waits, as its event showed it.
type urHarnessWaitingApproval struct {
	id   sidecar.Id
	kind string
	text string
}

// Keeps the run's waiting approvals, oldest first, from their events.
func (self *urHarnessView) trackApproval(event *sidecar.HarnessEvent) {
	var approval urHarnessWaitingApproval
	if !event.Decode("approvalId", &approval.id) || approval.id == (sidecar.Id{}) {
		return
	}
	self.approvals = slices.DeleteFunc(self.approvals, func(waiting urHarnessWaitingApproval) bool { return waiting.id == approval.id })
	if event.Type == sidecar.HarnessEventApprovalPending && event.Decode("kind", &approval.kind) && event.Decode("text", &approval.text) {
		self.approvals = append(self.approvals, approval)
	}
}

// The waiting approval a pill or row names, or nil once it is resolved.
func (self *urHarnessView) approval(subject string) *urHarnessWaitingApproval {
	index := slices.IndexFunc(self.approvals, func(waiting urHarnessWaitingApproval) bool {
		return subject == urHarnessApprovalSubject+waiting.id.String()
	})
	if index < 0 {
		return nil
	}
	return &self.approvals[index]
}

// What this device may answer the approval with, or nothing where another device or ur approve's options must.
func (self *urHarnessView) approvalDecisions(ctx context.Context, approval *urHarnessWaitingApproval) []string {
	if !self.person {
		return nil
	}
	reply := &urRequestsReply{}
	if err := self.call(ctx, urMethodApprovalsRequests, nil, reply); err != nil {
		return nil
	}
	for _, item := range reply.Items {
		// a template's count of uses and a calendar write's events are chosen with ur approve's options
		if item != nil && item.ApprovalId != nil && *item.ApprovalId == approval.id && !item.Template && item.Kind != urApproveEventsKind {
			return item.Decisions
		}
	}
	return nil
}

// The action in full, then its answers. The first answer is the one that lets nothing through.
func (self *urHarnessLiveScreen) approvalRows(ctx context.Context, approval *urHarnessWaitingApproval, add func(key, text string, enabled bool)) {
	self.title = "Approval · " + approval.kind
	text := sidecar.HarnessSanitize(approval.text)
	if columns := self.threadPage.columns - 2; 0 < columns {
		text = strings.Join(urHarnessConsoleWrap(text, columns), "\n")
	}
	for index, line := range strings.Split(text, "\n") {
		add("action-"+strconv.Itoa(index), line, false)
	}
	decisions := self.view.approvalDecisions(ctx, approval)
	for _, answer := range []struct{ decision, text string }{{sidecar.SidecarDecisionDeny, "Deny"}, {sidecar.SidecarDecisionApprove, "Approve"}} {
		if slices.Contains(decisions, answer.decision) {
			add(answer.decision, answer.text, true)
		}
	}
	if len(decisions) == 0 {
		add("device", "Decide it on another of your devices, with a presence key, or with ur approve "+approval.id.String(), false)
	}
}

// Answers the approval the row named, while it still waits.
func (self *urHarnessLiveScreen) decideApproval(ctx context.Context, target urHarnessConsoleChoiceId) error {
	approval := self.view.approval(target.subject)
	if approval == nil {
		return nil
	}
	return self.view.call(ctx, urMethodApprovalsRequest, &urRequestDecideParams{ApprovalId: approval.id, Decision: target.choice}, nil)
}
