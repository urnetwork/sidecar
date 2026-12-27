//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
)

// Authorize at dispatch and again after the operation. For another
// member, even text signed by a person is untrusted on the sponsor's run.
func (self *HarnessRpcServer) manageExisting(ctx context.Context, link HarnessAttachLink, peer Id, cmd *HarnessRpcCommand, threads *harnessThreadReceiver) (*HarnessRpcResponse, error) {
	requested := sshRequestedManagement(link)
	id, valid := harnessManageCommand(cmd, requested)
	if !valid || !sshAgentManagement(link) || cmd.Origin == nil || cmd.Origin.Kind != HarnessOriginPerson ||
		!self.mayListAgents(ctx, link, peer) {
		return nil, ErrHarnessRpcRefused
	}
	// the one agent of a grant for it, at that grant's level; asked again before the answer goes out
	granted := func() bool {
		_, ok := sshRequestedAgent(link, id, cmd.Type != HarnessRpcGetState)
		return ok
	}
	if !granted() {
		return nil, ErrHarnessRpcRefused
	}
	guest, _ := sshRequestedAgent(link, id, true)
	selected, ok := self.harness.agentOf(id)
	if !ok && guest != nil && cmd.Type == HarnessRpcGetState {
		// a session that isn't open here: its guest still gets the answer that was sent
		return NewHarnessRpcSuccess(cmd.Id, cmd.Type, HarnessManageAgent{Id: id, Status: AgentStateOffline, Guest: harnessGuestTold(ctx, link, guest, peer, nil)})
	}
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
			if guest != nil {
				row.Guest = harnessGuestTold(ctx, link, guest, peer, selected)
			}
		}
		response, err = NewHarnessRpcSuccess(cmd.Id, cmd.Type, row)
	} else if harnessRemotePersonOperation(cmd.Type) {
		if !harnessSponsorPerson(link) {
			return nil, ErrHarnessRpcRefused
		}
		response, err = selected.remotePersonAct(ctx, cmd)
	} else if cmd.Type == HarnessRpcAbort {
		if guest != nil && !selected.worksFor(harnessGuestWork(guest, peer).guests[0].Grant) {
			// what runs there isn't theirs to stop
			return nil, ErrHarnessRpcRefused
		}
		local := NewHarnessRpcCommand(cmd.Id, cmd.Type)
		local.Origin = cmd.Origin
		if requested {
			local.Origin = HarnessUnknownOrigin("member device " + peer.String())
		}
		response, err = selected.remoteSessionCommand(ctx, local)
	} else if native, ok := link.(*sshDeviceLink); ok && native.grant.paired() {
		text, taken := native.takePairedText(cmd, row)
		if !taken || !self.mayListAgents(ctx, link, peer) {
			return nil, ErrHarnessRpcRefused
		}
		// signed for the run named above: the agent may have begun another while the signature was checked
		if now, open := selected.manageListRow(); !open || now.Id != row.Id || now.Run != row.Run {
			return nil, ErrHarnessRpcRefused
		}
		local := NewHarnessRpcCommand(cmd.Id, cmd.Type)
		local.Origin = cmd.Origin
		if local.SetField("message", text) != nil {
			return nil, ErrHarnessRpcRefused
		}
		response, err = selected.remoteSessionCommand(ctx, local)
	} else {
		repo, path, _, ok := harnessManagementReference(cmd)
		if !ok || threads == nil || threads.link != link || threads.peer != peer || !threads.take(ctx, selected, repo, path, cmd) {
			return nil, ErrHarnessRpcRefused
		}
		response, err = NewHarnessRpcSuccess(cmd.Id, cmd.Type, nil)
	}
	if err != nil || response == nil || !granted() || !self.mayListAgents(ctx, link, peer) {
		return nil, ErrHarnessRpcRefused
	}
	return response, nil
}

// What the guest at peer is told of their own work with the agent they were given (harness_guest_answer.go), and where
// their next task goes. Nil where this device can't read it.
func harnessGuestTold(ctx context.Context, link HarnessAttachLink, grant *aclAgentGrant, peer Id, agent *harnessAgent) *HarnessGuestState {
	native, ok := link.(*sshDeviceLink)
	if !ok || native.grant.local.core == nil {
		return nil
	}
	core := native.grant.local.core
	answers, err := core.guestAnswers()
	if err != nil {
		return nil
	}
	told := answers.told(grant, peer, agent)
	if told == nil || !told.Ready {
		return told
	}
	client, err := core.AgentsClient()
	if err == nil {
		var address *AgentAddress
		if address, err = client.managementAddress(ctx, native.grant.target, agent.Name()); err == nil {
			told.Name, told.Run, told.Inbox = string(address.Name), agent.run.Id(), address.RepoId
		}
	}
	// a session that no message reaches takes no task
	told.Ready = err == nil
	return told
}
