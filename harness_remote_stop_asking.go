//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// "Stop asking in this session" over the management link that a person opened to another device of theirs, or to their enclave, by the
// request that they were shown (harness_act_shown.go). ur.io says it so, since it has no session of its own there. An agent, a program and
// another member have no part in it.
package sidecar

import (
	"context"
	"errors"
	"strings"
)

// The operation of HarnessRemoteControl whose body is a HarnessStopAskingCall.
const HarnessRemoteStopAsking = "stop_asking"

// The other device is from before it, so its session still asks.
var ErrHarnessStopAskingOutdated = errors.New("the other device needs an update before a session there can be told from here to stop asking")

// The person's word, given on another device, to ask no more about devices that were away.
type HarnessStopAskingCall struct {
	// the request that told the person of a device that was offline
	Approval string `json:"approval"`
}

// Tells the other device's session. Told twice, it is done once.
func (self *HarnessRemoteSession) StopAsking(ctx context.Context, call *HarnessStopAskingCall) error {
	if self == nil || self.codec.Mode() != HarnessRpcModeManage || !harnessSponsorPerson(self.codec.link) || call == nil {
		return ErrHarnessRpcRefused
	}
	if _, run := HarnessCallFromContext(ctx); run {
		return ErrHarnessRpcRefused
	}
	if _, ok := harnessWatchId(call.Approval); !ok {
		return ErrHarnessRpcRefused
	}
	cmd := NewHarnessRpcCommand(NewId().String(), HarnessRpcStopAsking)
	if cmd.SetField("approval", call.Approval) != nil {
		return ErrHarnessRpcRefused
	}
	response, err := self.call(ctx, cmd, HarnessRpcStopAsking)
	if err != nil {
		return err
	}
	return harnessStopAskingErrorOf(response)
}

// Why the other device didn't take the word, nil where it did.
func harnessStopAskingErrorOf(response *HarnessRpcResponse) error {
	switch {
	case response.Success:
		return nil
	case strings.HasPrefix(response.Error, harnessRpcUnknownCommand):
		return ErrHarnessStopAskingOutdated
	}
	return ErrHarnessRpcRefused
}

// Says it over the link that this view shares.
func (self *HarnessManagement) StopAsking(ctx context.Context, call *HarnessStopAskingCall) error {
	return self.ask(ctx, self.startTimeout(), func(ctx context.Context, link *HarnessRemoteSession) error {
		return link.StopAsking(ctx, call)
	})
}
