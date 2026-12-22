// The approvals of a run in the console's Needs you pill (DESIGN-UI.md CN6). Each shows the whole action as the daemon
// built it. Where this device may decide it, Deny and Approve stand under it and Enter answers, as ur approve does on the
// terminal. Where the network's rules count no approval from this device, it offers Deny alone and names the devices to
// approve on. One that comes in while the person types counts in the pill and takes over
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

// The approval as this device may answer it, or nil where another device or ur approve's options must.
func (self *urHarnessView) approvalHere(ctx context.Context, approval *urHarnessWaitingApproval) *urRequestItem {
	if !self.person {
		return nil
	}
	reply := &urRequestsReply{}
	if err := self.call(ctx, urMethodApprovalsRequests, nil, reply); err != nil {
		return nil
	}
	index := slices.IndexFunc(reply.Items, func(item *urRequestItem) bool {
		return item != nil && item.ApprovalId != nil && *item.ApprovalId == approval.id
	})
	// a template's count of uses and a calendar write's events are chosen with ur approve's options
	if index < 0 || reply.Items[index].Template || reply.Items[index].Kind == urApproveEventsKind || len(reply.Items[index].Decisions) == 0 {
		return nil
	}
	return reply.Items[index]
}

// The action in full, then its answers. The first answer is the one that lets nothing through.
func (self *urHarnessLiveScreen) approvalRows(ctx context.Context, approval *urHarnessWaitingApproval, add func(key, text string, enabled bool)) {
	self.title = "Approval · " + approval.kind
	note := func(key, text string) {
		text = sidecar.HarnessSanitize(text)
		if columns := self.threadPage.columns - 2; 0 < columns {
			text = strings.Join(urHarnessConsoleWrap(text, columns), "\n")
		}
		for index, line := range strings.Split(text, "\n") {
			add(key+"-"+strconv.Itoa(index), line, false)
		}
	}
	note("action", approval.text)
	item := self.view.approvalHere(ctx, approval)
	if item == nil {
		note("device", "Decide it on another of your devices, with a presence key, or with ur approve "+approval.id.String())
		return
	}
	if item.Channel == "presence" {
		note("presence", "This device made the request, so your presence key signs the answer.")
	}
	if item.Uncounted {
		note("elsewhere", urApproveElsewhere(item))
	} else if 0 < len(item.Elsewhere) {
		note("elsewhere", "Also waiting on "+strings.Join(item.Elsewhere, ", ")+".")
	}
	for _, answer := range []struct{ decision, text string }{{sidecar.SidecarDecisionDeny, "Deny"}, {sidecar.SidecarDecisionApprove, "Approve"}} {
		if slices.Contains(item.Decisions, answer.decision) {
			add(answer.decision, answer.text, true)
		}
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
