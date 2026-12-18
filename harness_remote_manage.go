//go:build !ios_extension && !sidecar_http && !js

// A verified management channel targets an existing native agent by id.
// The destination derives the author of each instruction from the
// authenticated caller. No command can override that origin.

package sidecar

import (
	"context"
	"encoding/json"
	"slices"
)

// Only an actual carried person's SSH channel can control an agent. A
// read-only grant in a roster, a run or a test transport is insufficient.
func sshAgentManagement(link HarnessAttachLink) bool {
	d, ok := link.(*sshDeviceLink)
	if !ok || d == nil || d.launchOnly || d.joinOnly != (Id{}) || d.grant == nil || d.grant.local == nil {
		return false
	}
	h := d.Header()
	return h.SidecarId == d.grant.source.Id && h.Mode == HarnessAttachModeCarried && h.Origin != nil &&
		h.Origin.Kind == HarnessOriginPerson && harnessOriginCheck(h.Origin) == nil
}

// Preserve only the opaque id and the activity state to list or wait on
// another member's agent. Even sorting by a private name could reveal it.
func harnessRequestedAgent(row HarnessManageAgent) HarnessManageAgent {
	return HarnessManageAgent{Id: row.Id, Status: row.Status}
}

// Neither the agent's model, its program nor its session or name is
// needed to address it. Nothing in a model's reply travels this path.
func harnessRequestedList(list *HarnessManageListReply) {
	for i, row := range list.Agents {
		list.Agents[i] = harnessRequestedAgent(row)
	}
	slices.SortFunc(list.Agents, func(a, b HarnessManageAgent) int { return a.Id.Cmp(b.Id) })
}

// Reject extra arguments, alternate identifiers, incomplete instructions
// and owner-only operations before looking up an agent.
func harnessManageCommand(cmd *HarnessRpcCommand, requested bool) (Id, bool) {
	id, err := ParseId(cmd.Agent())
	if err != nil || id == (Id{}) || id.String() != cmd.Agent() {
		return Id{}, false
	}
	switch cmd.Type {
	case HarnessRpcPrompt, HarnessRpcSteer, HarnessRpcFollowUp:
		var text string
		if requested && cmd.Type == HarnessRpcFollowUp || len(cmd.fields) != 5 || !cmd.Decode("message", &text) || text == "" {
			return Id{}, false
		}
		if _, _, _, ok := harnessManagementReference(cmd); !ok {
			return Id{}, false
		}
	case HarnessRpcAbort, HarnessRpcGetState, HarnessRpcGetMessages:
		if requested && cmd.Type == HarnessRpcGetMessages {
			return Id{}, false
		}
		if len(cmd.fields) != 1 {
			return Id{}, false
		}
	default:
		return Id{}, false
	}
	return id, true
}

// Authorize at dispatch and again after the operation. For another
// member, even text signed by a person is untrusted on the sponsor's run.
func (self *HarnessRpcServer) manageExisting(ctx context.Context, link HarnessAttachLink, peer Id, cmd *HarnessRpcCommand, threads *harnessThreadReceiver) (*HarnessRpcResponse, error) {
	requested := sshRequestedManagement(link)
	id, valid := harnessManageCommand(cmd, requested)
	if !valid || !sshAgentManagement(link) || cmd.Origin == nil || cmd.Origin.Kind != HarnessOriginPerson ||
		!self.mayListAgents(ctx, link, peer) {
		return nil, ErrHarnessRpcRefused
	}
	selected, ok := self.harness.agentOf(id)
	if !ok || selected == nil || selected.harness != self.harness {
		return nil, ErrHarnessRpcRefused
	}
	row, open := selected.manageListRow()
	if !open || row.Id != id || !self.mayListAgents(ctx, link, peer) {
		return nil, ErrHarnessRpcRefused
	}
	var response *HarnessRpcResponse
	var err error
	if cmd.Type == HarnessRpcGetMessages {
		response, err = selected.remoteMessages(ctx, link, cmd)
	} else if cmd.Type == HarnessRpcGetState {
		member, _, _ := selected.workMember(clockOrReal(self.harness.clock).Now())
		row.Status = member.Busy
		if requested {
			row = harnessRequestedAgent(row)
		}
		response, err = NewHarnessRpcSuccess(cmd.Id, cmd.Type, row)
	} else if cmd.Type == HarnessRpcAbort {
		local := NewHarnessRpcCommand(cmd.Id, cmd.Type)
		local.Origin = cmd.Origin
		if requested {
			local.Origin = HarnessUnknownOrigin("member device " + peer.String())
		}
		response, err = selected.remoteSessionCommand(ctx, local)
	} else {
		repo, path, _, ok := harnessManagementReference(cmd)
		if !ok || threads == nil || threads.link != link || threads.peer != peer || !threads.take(ctx, selected, repo, path, cmd) {
			return nil, ErrHarnessRpcRefused
		}
		response, err = NewHarnessRpcSuccess(cmd.Id, cmd.Type, nil)
	}
	if err != nil || response == nil || !self.mayListAgents(ctx, link, peer) {
		return nil, ErrHarnessRpcRefused
	}
	return response, nil
}

// Address an open agent on a management link. Submit once and never
// replay a mutation on a reconnected channel.
func (self *HarnessRemoteSession) ManageAgent(ctx context.Context, id Id, operation, text string) (*HarnessManageAgent, error) {
	return self.manageAgent(ctx, id, operation, text, nil)
}

// Resolve the current address only on the same verified caller channel.
func (self *HarnessRemoteSession) manageAgent(ctx context.Context, id Id, operation, text string, explicit *harnessManagementAddress) (*HarnessManageAgent, error) {
	if self == nil || self.codec.Mode() != HarnessRpcModeManage || !sshAgentManagement(self.codec.link) {
		return nil, ErrHarnessRpcRefused
	}
	cmd := NewHarnessRpcCommand(self.codec.newId(), operation)
	if cmd.SetField("agent", id.String()) != nil || text != "" && cmd.SetField("message", text) != nil {
		return nil, ErrHarnessRpcRefused
	}
	response, err := self.callAddressed(ctx, cmd, operation, explicit)
	if err != nil {
		return nil, err
	}
	if response == nil || !response.Success {
		return nil, ErrHarnessRpcRefused
	}
	if operation != HarnessRpcGetState {
		return nil, nil
	}
	var row HarnessManageAgent
	if json.Unmarshal(response.Data, &row) != nil || row.Id != id {
		return nil, ErrHarnessRpcRefused
	}
	if sshRequestedManagement(self.codec.link) {
		row = harnessRequestedAgent(row)
	}
	return &row, nil
}
