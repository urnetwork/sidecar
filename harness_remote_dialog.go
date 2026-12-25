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
	isWatched := func() bool {
		self.host.lock.Lock()
		defer self.host.lock.Unlock()
		return self.watch != nil && self.watch.Level != "status" &&
			(len(self.watch.Agents) == 0 || slices.Contains(self.watch.Agents, agent.String()))
	}
	turn := &harnessLinkTurn{agent: agent, limit: self.answerTimeout()}
	err := self.askInTurn(ctx, turn, self.answerTimeout(), func(ctx context.Context, link *HarnessRemoteSession) error {
		if channel != link || !harnessSponsorPerson(link.codec.link) || !isWatched() {
			return ErrHarnessRpcRefused
		}
		return link.respondUi(ctx, agent, request, response)
	})
	if err != nil {
		return ErrHarnessRpcRefused
	}
	return nil
}

// Sends the answer to an agent's dialog back over the link.
func (self *HarnessRemoteSession) respondUi(ctx context.Context, agent Id, request *HarnessUiRequest, response *HarnessUiResponse) error {
	cmd := NewHarnessRpcCommand(self.codec.newId(), HarnessRpcUiResponse)
	if cmd.SetField("agent", agent.String()) != nil || cmd.SetField("request_id", request.Id) != nil ||
		response.Value != nil && cmd.SetField("value", *response.Value) != nil ||
		response.Confirmed != nil && cmd.SetField("confirmed", *response.Confirmed) != nil ||
		response.Cancelled && cmd.SetField("cancelled", true) != nil {
		return ErrHarnessRpcRefused
	}
	reply, err := self.call(ctx, cmd, HarnessRpcUiResponse)
	if err != nil || reply == nil || !reply.Success {
		return ErrHarnessRpcRefused
	}
	return nil
}
