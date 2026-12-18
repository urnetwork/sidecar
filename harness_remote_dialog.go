//go:build !ios_extension && !sidecar_http && !js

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

// Check that the request is still pending for the exact selected run,
// not another agent with a visible question. The broker checks again.
func (self *harnessWatchSender) answer(ctx context.Context, cmd *HarnessRpcCommand) error {
	refuse := func() error {
		return self.codec.WriteResponse(NewHarnessRpcFailure(cmd.Id, cmd.Type, harnessRpcManageRefusal))
	}
	if self.options == nil || self.options.Level == "status" || self.harness.ui == nil || !self.allowed(ctx) ||
		cmd.Origin == nil || cmd.Origin.Kind != HarnessOriginPerson {
		return refuse()
	}
	id := self.selected
	count := 2
	if id == (Id{}) {
		var ok bool
		id, ok = harnessWatchId(cmd.Agent())
		if !ok {
			return refuse()
		}
		count++
	}
	if len(self.options.Agents) != 0 && !slices.Contains(self.options.Agents, id.String()) || len(cmd.fields) != count {
		return refuse()
	}
	agent, ok := self.harness.agentOf(id)
	if !ok || agent == nil {
		return refuse()
	}
	row, open := agent.manageListRow()
	if !open || row.Run == (Id{}) {
		return refuse()
	}
	response := &HarnessUiResponse{}
	if !cmd.Decode("request_id", &response.Id) || response.Id == "" {
		return refuse()
	}
	switch {
	case cmd.Field("value") != nil:
		if !cmd.Decode("value", &response.Value) || response.Value == nil {
			return refuse()
		}
	case cmd.Field("confirmed") != nil:
		if !cmd.Decode("confirmed", &response.Confirmed) || response.Confirmed == nil {
			return refuse()
		}
	case cmd.Field("cancelled") != nil:
		if !cmd.Decode("cancelled", &response.Cancelled) || !response.Cancelled {
			return refuse()
		}
	default:
		return refuse()
	}
	broker := self.harness.ui
	broker.stateLock.Lock()
	pending := broker.idPendings[response.Id]
	valid := pending != nil && pending.agentId == id && pending.runId == row.Run && harnessRemoteAnswer(pending.request, response)
	broker.stateLock.Unlock()
	if !valid || !self.allowed(ctx) || broker.Respond(response) != nil || !self.allowed(ctx) {
		return refuse()
	}
	reply, err := NewHarnessRpcSuccess(cmd.Id, cmd.Type, nil)
	if err != nil {
		return err
	}
	return self.codec.WriteResponse(reply)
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
