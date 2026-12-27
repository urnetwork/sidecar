//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
)

// The receiving end's answer to the command.
func (self *HarnessRpcServer) stopAsking(ctx context.Context, codec *HarnessRpcCodec, peer Id, cmd *HarnessRpcCommand) *HarnessRpcResponse {
	refusal := NewHarnessRpcFailure(cmd.Id, cmd.Type, harnessRpcManageRefusal)
	if harnessOriginCheck(cmd.Origin) != nil || cmd.Origin.Kind != HarnessOriginPerson || !harnessSponsorPerson(codec.link) || !self.mayListAgents(ctx, codec.link, peer) {
		return refusal
	}
	approval := ""
	if len(cmd.fields) != 1 || !cmd.Decode("approval", &approval) {
		return refusal
	}
	approvalId, ok := harnessWatchId(approval)
	if !ok || self.harness.StopAskingAwayShown(ctx, approvalId) != nil {
		return refusal
	}
	response, err := NewHarnessRpcSuccess(cmd.Id, cmd.Type, nil)
	if err != nil {
		return refusal
	}
	return response
}
