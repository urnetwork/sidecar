//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A management read may use the currently verified record and its
// capture rules. The live model context is never a source of output.
package sidecar

import (
	"context"
	"encoding/json"
)

// The response is content for the sponsor's UI. It cannot establish
// run authority, approve another action or become a model instruction.
type HarnessRemoteMessages struct {
	Agent     Id                  `json:"agent"`
	Run       Id                  `json:"run"`
	Writer    Id                  `json:"writer"`
	Untrusted bool                `json:"untrusted"`
	Messages  []*HarnessPiMessage `json:"messages"`
}

// Read the current agent's recorded text on a management channel. The
// ordinary session mode has a fixed agent and uses its own get_messages.
func (self *HarnessRemoteSession) ManagedMessages(ctx context.Context, agent Id) (*HarnessRemoteMessages, error) {
	if self == nil || agent == (Id{}) || self.codec.Mode() != HarnessRpcModeManage || !harnessSponsorPerson(self.codec.link) {
		return nil, ErrHarnessRpcRefused
	}
	cmd := NewHarnessRpcCommand(self.codec.newId(), HarnessRpcGetMessages)
	if cmd.SetField("agent", agent.String()) != nil {
		return nil, ErrHarnessRpcRefused
	}
	reply, err := self.call(ctx, cmd, HarnessRpcGetMessages)
	if err != nil {
		return nil, err
	}
	result := &HarnessRemoteMessages{}
	native := self.codec.link.(*sshDeviceLink)
	if reply == nil || !reply.Success || json.Unmarshal(reply.Data, result) != nil || result.Writer != native.grant.target || result.Agent != agent || result.Run == (Id{}) || !result.Untrusted || result.Messages == nil || !self.allowed(ctx) {
		return nil, ErrHarnessRpcRefused
	}
	return result, nil
}
