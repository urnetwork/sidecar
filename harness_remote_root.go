//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A person may start an ordinary independent root on their own host
// (QD-2088). A run, a requested grant and a program each have different
// authority. None can enter through this path.
package sidecar

import (
	"context"
	"encoding/json"
)

// Require both a sponsor's live management link and the carried
// person's identity. An omitted parent or empty grant is insufficient.
func harnessSponsorPerson(link HarnessAttachLink) bool {
	return sshAgentManagement(link) && !sshRequestedManagement(link)
}

// Only the registered name and host-assigned id cross in a launch response.
type harnessPersonLaunchReply struct {
	Name  string `json:"name"`
	Agent Id     `json:"agent"`
}

// Launch one sponsor-owned root. This call never replays a command
// automatically, including when the link ends before the reply.
func (self *HarnessRemoteSession) LaunchAgent(ctx context.Context, spec *HarnessAgentSpec) (Id, error) {
	if self == nil || self.codec.Mode() != HarnessRpcModeManage || !harnessSponsorPerson(self.codec.link) || spec == nil ||
		spec.Program != nil || spec.Parent != nil || spec.Profile != "" || spec.MaxTurnCount != 0 || spec.Name == "" || spec.Instructions == "" || spec.Model == "" {
		return Id{}, ErrHarnessRpcRefused
	}
	if _, run := HarnessCallFromContext(ctx); run {
		return Id{}, ErrHarnessRpcRefused
	}
	cmd := NewHarnessRpcCommand(NewId().String(), HarnessRpcLaunchAgent)
	if cmd.SetField("name", spec.Name) != nil || cmd.SetField("model", spec.Model) != nil || cmd.SetField("instructions", spec.Instructions) != nil ||
		spec.Tools != nil && cmd.SetField("tools", spec.Tools) != nil || spec.Budget != nil && cmd.SetField("budget", spec.Budget) != nil ||
		0 < len(spec.GitHostRepositories) && cmd.SetField("git_repositories", spec.GitHostRepositories) != nil {
		return Id{}, ErrHarnessRpcRefused
	}
	response, err := self.call(ctx, cmd, HarnessRpcLaunchAgent)
	if err != nil {
		return Id{}, err
	}
	var result harnessPersonLaunchReply
	if response == nil || !response.Success || json.Unmarshal(response.Data, &result) != nil || result.Agent == (Id{}) || result.Name == "" {
		return Id{}, ErrHarnessRpcRefused
	}
	return result.Agent, nil
}
