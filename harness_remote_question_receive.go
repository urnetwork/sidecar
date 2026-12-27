//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"slices"
)

// Takes the answer of a person who watches the run from another device of theirs. The link answers only what its watch
// shows, and the broker takes one answer, for the exact agent, run and question.
func (self *harnessWatchSender) answerQuestion(ctx context.Context, cmd *HarnessRpcCommand) error {
	refuse := func() error {
		return self.codec.WriteResponse(NewHarnessRpcFailure(cmd.Id, cmd.Type, harnessRpcManageRefusal))
	}
	if self.options == nil || self.options.Level == "status" || self.harness.questions == nil || !self.allowed(ctx) ||
		cmd.Origin == nil || cmd.Origin.Kind != HarnessOriginPerson {
		return refuse()
	}
	agentId, named := harnessWatchId(cmd.Agent())
	var run string
	response := &HarnessQuestionResponse{}
	if !named || len(cmd.fields) != 3 || !cmd.Decode("run", &run) || !cmd.Decode("response", response) ||
		len(self.options.Agents) != 0 && !slices.Contains(self.options.Agents, agentId.String()) {
		return refuse()
	}
	runId, named := harnessWatchId(run)
	if !named || self.harness.AnswerQuestion(agentId, runId, response) != nil {
		return refuse()
	}
	reply, err := NewHarnessRpcSuccess(cmd.Id, cmd.Type, nil)
	if err != nil {
		return err
	}
	return self.codec.WriteResponse(reply)
}
