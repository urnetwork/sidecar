// The approvals of a run in the console's Needs you pill (DESIGN-UI.md CN6). Each shows the whole action as the daemon
// built it. Where this device may decide it, Deny and Approve stand under it and Enter answers, as ur approve does on the
// terminal. Where the network's rules count no approval from this device, or it takes a presence key that the person
// doesn't have here, it offers Deny alone and names the devices to approve on. One that comes in while the person types
// counts in the pill and takes over nothing, so no key meant for the prompt can answer it.
package cli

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
	// the request that the rows last showed with its answers, which the decision names
	requestSha256 string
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

// The approval as this device may answer it, or nil where another device or ur approve's options must. read is false
// while the daemon does not list the request: the run's event comes before the request stands in the log it lists from.
func (self *urHarnessView) approvalHere(ctx context.Context, approval *urHarnessWaitingApproval) (item *urRequestItem, read bool, returnErr error) {
	if !self.person {
		return nil, true, nil
	}
	reply := &urRequestsReply{}
	if err := self.call(ctx, urMethodApprovalsRequests, &sidecar.DaemonApprovalsParams{Network: self.network}, reply); err != nil {
		return nil, false, err
	}
	index := slices.IndexFunc(reply.Items, func(item *urRequestItem) bool {
		return item != nil && item.ApprovalId != nil && *item.ApprovalId == approval.id
	})
	if index < 0 {
		return nil, false, nil
	}
	// a template's count of uses and a calendar write's events are chosen with ur approve's options, and it shows a
	// message's files whole first
	if found := reply.Items[index]; !found.Template && found.Kind != urApproveEventsKind && found.Files == nil && len(found.Decisions) != 0 {
		item = found
	}
	return item, true, nil
}

// Whether the takeover over the screen is of an approval whose request is not read yet, or not whole, to be asked for
// again.
func (self *urHarnessLiveScreen) approvalWaits() bool {
	return self.approvalUnread && self.input.focus == urHarnessFocusTakeover &&
		strings.HasPrefix(self.input.activePill.subject, urHarnessApprovalSubject) && self.input.activeTakeoverRows() != nil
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
	item, read, err := self.view.approvalHere(ctx, approval)
	// one that lacks the line of a disclosure takes a yes once that is here, so it is asked for again too
	self.approvalUnread = !read || item != nil && item.AwaitsDisclosure && !item.KeyMissing
	action := approval.text
	if item != nil && item.Text != "" {
		// the request as this device answers it, with the disclosure that opens it, which the run's event is without
		action = item.Text
	}
	note("action", action)
	if item == nil {
		if err != nil {
			note("cause", "This device can't read the request now: "+err.Error())
		}
		note("device", "Decide it on another of your devices, with a presence key, or with ur approve "+approval.id.String())
		return
	}
	approval.requestSha256 = item.RequestSha256
	if item.Channel == "presence" && !item.KeyMissing {
		note("presence", "This device made the request, so your presence key signs the answer.")
	}
	switch {
	case item.Uncounted:
		note("elsewhere", urApproveCountedOn(item))
	case item.KeyMissing:
		note("elsewhere", urApproveKeyedOn(item))
	case 0 < len(item.Elsewhere):
		note("elsewhere", "Also waiting on "+strings.Join(item.Elsewhere, ", ")+".")
	}
	for _, answer := range []struct{ decision, text string }{{sidecar.SidecarDecisionDeny, "Deny"}, {sidecar.SidecarDecisionApprove, "Approve"}} {
		if slices.Contains(urRequestAnswers(item), answer.decision) {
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
	return self.view.call(ctx, urMethodApprovalsRequest, &urRequestDecideParams{Network: self.view.network, ApprovalId: approval.id, RequestSha256: approval.requestSha256, Decision: target.choice}, nil)
}
