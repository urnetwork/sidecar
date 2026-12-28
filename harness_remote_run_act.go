//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The person stops one job of a session on another device of theirs, or on their enclave, and takes back a message that waits there
// (harness_run_act.go), over the management link that they opened to it. An agent, a program and another member have no part in it, nor
// has a link that shows one joined session.
package sidecar

import (
	"context"
	"encoding/json"
	"strings"
)

// The operation of HarnessRemoteControl whose body is a HarnessRunActCall.
const HarnessRemoteRunAct = "run_act"

// What a HarnessRunActCall does.
const (
	HarnessRunActStopJob  = "stop_job"
	HarnessRunActTakeBack = "take_back"
)

// A request from the person's other device to stop one job of an agent here, or to take back a message that waits.
type HarnessRunActCall struct {
	// HarnessRunActStopJob or HarnessRunActTakeBack
	Act   string `json:"act"`
	Agent string `json:"agent"`
	// the job's or the message's
	Id string `json:"id"`
}

// Whether the request names one of the two acts and well-formed ids.
func (self *HarnessRunActCall) valid() bool {
	if self == nil || self.Act != HarnessRunActStopJob && self.Act != HarnessRunActTakeBack {
		return false
	}
	_, agent := harnessWatchId(self.Agent)
	_, id := harnessWatchId(self.Id)
	return agent && id
}

// Does it on the other device.
func (self *HarnessRemoteSession) RunAct(ctx context.Context, call *HarnessRunActCall) (*HarnessRunActReply, error) {
	if self == nil || self.codec.Mode() != HarnessRpcModeManage || !harnessSponsorPerson(self.codec.link) || !call.valid() {
		return nil, ErrHarnessRpcRefused
	}
	if _, run := HarnessCallFromContext(ctx); run {
		return nil, ErrHarnessRpcRefused
	}
	cmd := NewHarnessRpcCommand(NewId().String(), HarnessRpcRunAct)
	// not named agent: that name makes a command one of the agent commands, whose rules let a member's device in too
	if cmd.SetField("act", call.Act) != nil || cmd.SetField("run_agent", call.Agent) != nil || cmd.SetField("of", call.Id) != nil {
		return nil, ErrHarnessRpcRefused
	}
	response, err := self.call(ctx, cmd, HarnessRpcRunAct)
	if err != nil {
		return nil, err
	}
	return harnessRunActReplyOf(response)
}

// The answer in a response. A device that doesn't know the command counts as outdated.
func harnessRunActReplyOf(response *HarnessRpcResponse) (*HarnessRunActReply, error) {
	if !response.Success && strings.HasPrefix(response.Error, harnessRpcUnknownCommand) {
		return nil, ErrHarnessRunActOutdated
	}
	reply := &HarnessRunActReply{}
	if !response.Success || json.Unmarshal(response.Data, reply) != nil || reply.State == "" {
		return nil, ErrHarnessRpcRefused
	}
	return reply, nil
}

// Does it over the link that this view shares.
func (self *HarnessManagement) RunAct(ctx context.Context, call *HarnessRunActCall) (*HarnessRunActReply, error) {
	var reply *HarnessRunActReply
	err := self.ask(ctx, self.startTimeout(), func(ctx context.Context, link *HarnessRemoteSession) (err error) {
		reply, err = link.RunAct(ctx, call)
		return err
	})
	if err != nil {
		return nil, err
	}
	return reply, nil
}
