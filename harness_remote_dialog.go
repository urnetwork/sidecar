//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

package sidecar

import (
	"context"
	"slices"
)

// Only one answer to a locally recognized choice can cross. Neither
// credentials, approval nor disclosure acknowledgement is a choice.
func harnessRemoteAnswer(request *HarnessUiRequest, answer *HarnessUiResponse) bool {
	clean := harnessRelayedDialog(request)
	if clean == nil || answer == nil || answer.Id != clean.Id || answer.Acknowledged ||
		(clean.Method != HarnessUiSelect && clean.Method != HarnessUiConfirm) {
		return false
	}
	if answer.Cancelled {
		return answer.Value == nil && answer.Confirmed == nil
	}
	switch clean.Method {
	case HarnessUiSelect:
		return answer.Value != nil && answer.Confirmed == nil && slices.Contains(clean.Options, *answer.Value)
	case HarnessUiConfirm:
		return answer.Value == nil && answer.Confirmed != nil
	}
	return false
}

// Answer a request that this view received on the same verified link.
func (self *HarnessManagement) respondUi(ctx context.Context, channel *HarnessRemoteSession, agent Id, request *HarnessUiRequest, response *HarnessUiResponse) error {
	if !harnessRemoteAnswer(request, response) {
		return ErrHarnessRpcRefused
	}
	self.host.lock.Lock()
	defer self.host.lock.Unlock()
	link, err := self.currentWithLock(ctx)
	if err != nil || channel != link || !harnessSponsorPerson(link.codec.link) || self.watch == nil || self.watch.Level == "status" ||
		len(self.watch.Agents) != 0 && !slices.Contains(self.watch.Agents, agent.String()) {
		return ErrHarnessRpcRefused
	}
	cmd := NewHarnessRpcCommand(link.codec.newId(), HarnessRpcUiResponse)
	if cmd.SetField("agent", agent.String()) != nil || cmd.SetField("request_id", request.Id) != nil ||
		response.Value != nil && cmd.SetField("value", *response.Value) != nil ||
		response.Confirmed != nil && cmd.SetField("confirmed", *response.Confirmed) != nil ||
		response.Cancelled && cmd.SetField("cancelled", true) != nil {
		return ErrHarnessRpcRefused
	}
	reply, err := link.call(ctx, cmd, HarnessRpcUiResponse)
	if err != nil || reply == nil || !reply.Success {
		return ErrHarnessRpcRefused
	}
	return nil
}
