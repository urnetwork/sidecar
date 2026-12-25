//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A person tunes a model on another computer of theirs (DESIGN-COMPUTE.md, 55.16): over the management link they
// open to it, its tuning (package tuning) answers their other devices what it answers them there. That computer keeps
// every key, counts what it spends and holds to its own limit. An agent, a program and another member have no part in it.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
)

// The operation of HarnessRemoteControl whose body is a HarnessTuneCall.
const HarnessRemoteTune = "tune"

// The other device is from before it, so nothing was asked of its tuning.
var ErrHarnessTuneOutdated = errors.New("the other device needs an update before a model can be tuned there from here")

// Asks the tuning of the other device once. A call that spends isn't sent again, whatever becomes of its answer.
func (self *HarnessRemoteSession) Tune(ctx context.Context, call *HarnessTuneCall) (*HarnessTuneReply, error) {
	if self == nil || self.codec.Mode() != HarnessRpcModeManage || !harnessSponsorPerson(self.codec.link) || call == nil || call.Method == "" {
		return nil, ErrHarnessRpcRefused
	}
	if _, run := HarnessCallFromContext(ctx); run {
		return nil, ErrHarnessRpcRefused
	}
	cmd := NewHarnessRpcCommand(NewId().String(), HarnessRpcTune)
	if cmd.SetField("method", call.Method) != nil || len(call.Params) != 0 && cmd.SetField("params", call.Params) != nil {
		return nil, ErrHarnessRpcRefused
	}
	response, err := self.call(ctx, cmd, HarnessRpcTune)
	if err != nil {
		return nil, err
	}
	return harnessTuneReplyOf(response)
}

// The answer in a tune response; a host that doesn't know the command counts as outdated.
func harnessTuneReplyOf(response *HarnessRpcResponse) (*HarnessTuneReply, error) {
	if !response.Success && strings.HasPrefix(response.Error, harnessRpcUnknownCommand) {
		return nil, ErrHarnessTuneOutdated
	}
	reply := &HarnessTuneReply{}
	if !response.Success || json.Unmarshal(response.Data, reply) != nil || (len(reply.Answer) == 0) == (reply.Refusal == "") {
		return nil, ErrHarnessRpcRefused
	}
	return reply, nil
}

// Sends a tune call over the link this view shares.
func (self *HarnessManagement) Tune(ctx context.Context, call *HarnessTuneCall) (*HarnessTuneReply, error) {
	var reply *HarnessTuneReply
	err := self.ask(ctx, self.startTimeout(), func(ctx context.Context, link *HarnessRemoteSession) (err error) {
		reply, err = link.Tune(ctx, call)
		return err
	})
	if err != nil {
		return nil, err
	}
	return reply, nil
}
