//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A person gives a port of another computer of theirs a public name, lists those names, ends one, and changes who may
// open one (DESIGN.md, 13.10): over the management link they open to it, that computer answers what its own daemon
// answers there. It asks for the approval itself, and the approval is the one it always was. An agent, a program and
// another member have no part in it, nor has a link with a login. A person's cloud computer answers as a device does, for
// the ports of its agents' container (tls_publish_container.go).
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
)

// The operation of HarnessRemoteControl whose body is a HarnessNamesCall.
const HarnessRemoteNames = "names"

// The other device is from before it, so nothing was asked of it.
var ErrHarnessNamesOutdated = errors.New("the other device needs an update before its public names can be managed from here")

// Asks the other device once. A call isn't sent again, whatever becomes of its answer.
func (self *HarnessRemoteSession) Names(ctx context.Context, call *HarnessNamesCall) (*HarnessNamesReply, error) {
	if self == nil || self.codec.Mode() != HarnessRpcModeManage || !harnessNamesManagement(self.codec.link) || call == nil || call.Method == "" {
		return nil, ErrHarnessRpcRefused
	}
	if _, run := HarnessCallFromContext(ctx); run || SidecarProgramCalls(ctx) {
		return nil, ErrHarnessRpcRefused
	}
	cmd := NewHarnessRpcCommand(NewId().String(), HarnessRpcNames)
	if cmd.SetField("method", call.Method) != nil || len(call.Params) != 0 && cmd.SetField("params", call.Params) != nil {
		return nil, ErrHarnessRpcRefused
	}
	response, err := self.call(ctx, cmd, HarnessRpcNames)
	if err != nil {
		return nil, err
	}
	return harnessNamesReplyOf(response)
}

// The answer in a names response; a host that doesn't know the command counts as outdated.
func harnessNamesReplyOf(response *HarnessRpcResponse) (*HarnessNamesReply, error) {
	if !response.Success && strings.HasPrefix(response.Error, harnessRpcUnknownCommand) {
		return nil, ErrHarnessNamesOutdated
	}
	reply := &HarnessNamesReply{}
	if !response.Success || json.Unmarshal(response.Data, reply) != nil || (len(reply.Answer) == 0) == (reply.Refusal == "") {
		return nil, ErrHarnessRpcRefused
	}
	return reply, nil
}

// Sends a names call over the link this view shares.
func (self *HarnessManagement) Names(ctx context.Context, call *HarnessNamesCall) (*HarnessNamesReply, error) {
	var reply *HarnessNamesReply
	err := self.ask(ctx, self.startTimeout(), func(ctx context.Context, link *HarnessRemoteSession) (err error) {
		reply, err = link.Names(ctx, call)
		return err
	})
	if err != nil {
		return nil, err
	}
	return reply, nil
}
