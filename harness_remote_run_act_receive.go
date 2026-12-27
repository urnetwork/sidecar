//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
)

// Answers HarnessRpcRunAct: for the person at another device of theirs, about a run of this device's harness alone. The grant is read
// again before the answer goes out, since a message's text is in it.
func (self *HarnessRpcServer) serveRunAct(ctx context.Context, codec *HarnessRpcCodec, peer Id, cmd *HarnessRpcCommand) error {
	refuse := func() error {
		return codec.WriteResponse(NewHarnessRpcFailure(cmd.Id, cmd.Type, harnessRpcManageRefusal))
	}
	allowed := func() bool { return harnessSponsorPerson(codec.link) && self.mayListAgents(ctx, codec.link, peer) }
	if harnessOriginCheck(cmd.Origin) != nil || cmd.Origin.Kind != HarnessOriginPerson || !allowed() {
		return refuse()
	}
	link, ok := codec.link.(*sshDeviceLink)
	call := &HarnessRunActCall{}
	if !ok || link.grant.source.Id != peer || link.grant.target != link.grant.local.device || len(cmd.fields) != 3 ||
		!cmd.Decode("act", &call.Act) || !cmd.Decode("run_agent", &call.Agent) || !cmd.Decode("of", &call.Id) || !call.valid() {
		return refuse()
	}
	agent, _ := harnessWatchId(call.Agent)
	var reply *HarnessRunActReply
	var err error
	if call.Act == HarnessRunActStopJob {
		reply, err = self.harness.StopJob(agent, call.Id)
	} else {
		reply, err = self.harness.TakeBackMessage(agent, call.Id)
	}
	if err != nil {
		return refuse()
	}
	response, err := NewHarnessRpcSuccess(cmd.Id, cmd.Type, reply)
	if err != nil {
		return refuse()
	}
	encoded, err := response.MarshalJSON()
	if err != nil || !allowed() {
		return refuse()
	}
	err = codec.writeLine(encoded)
	if errors.Is(err, ErrHarnessRpcLineTooLong) {
		return refuse()
	}
	return err
}
