//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
)

// Answers one method of this device's tuning for the person at another device of theirs, who may start agents here too.
// The grant is read again before the tuning is asked and before its answer goes out.
func (self *HarnessRpcServer) serveTune(ctx context.Context, codec *HarnessRpcCodec, peer Id, cmd *HarnessRpcCommand) error {
	refuse := func() error {
		return codec.WriteResponse(NewHarnessRpcFailure(cmd.Id, cmd.Type, harnessRpcManageRefusal))
	}
	allowed := func() bool { return harnessSponsorPerson(codec.link) && self.mayListAgents(ctx, codec.link, peer) }
	if harnessOriginCheck(cmd.Origin) != nil || cmd.Origin.Kind != HarnessOriginPerson || !allowed() {
		return refuse()
	}
	link := codec.link.(*sshDeviceLink)
	call := &HarnessTuneCall{Params: cmd.Field("params")}
	count := 1
	if call.Params != nil {
		count++
	}
	if link.grant.source.Id != peer || link.grant.target != link.grant.local.device || len(cmd.fields) != count || !cmd.Decode("method", &call.Method) || call.Method == "" {
		return refuse()
	}
	reply := &HarnessTuneReply{Refusal: HarnessTuneRefusalNone}
	if self.harness.tune != nil {
		if handler := self.harness.tune(); handler != nil {
			var err error
			if reply, err = handler(ctx, call); err != nil || reply == nil {
				return refuse()
			}
		}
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
