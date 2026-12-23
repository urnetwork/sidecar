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
	} else if harnessRemotePersonOperation(cmd.Type) {
		if !harnessSponsorPerson(link) {
			return nil, ErrHarnessRpcRefused
		}
		response, err = selected.remotePersonAct(ctx, cmd)
	} else if cmd.Type == HarnessRpcAbort {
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
	if err != nil || response == nil || !self.mayListAgents(ctx, link, peer) {
		return nil, ErrHarnessRpcRefused
	}
	return response, nil
}
