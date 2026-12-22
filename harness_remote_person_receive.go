//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"slices"
)

// The receiving end of a person's own act, on the agent the command names. It
// takes the same path as the app's and the terminal's, so a stale revision and
// a run that moved on are refused the same way.
func (self *harnessAgent) remotePersonAct(ctx context.Context, command *HarnessRpcCommand) (*HarnessRpcResponse, error) {
	if command.Type == HarnessRpcQuestions {
		params := &HarnessRunQuestions{}
		if !command.personParams(params) || params.Run != self.run.Id() {
			return nil, ErrHarnessRpcRefused
		}
		// a question no one attended took its recommended answer already
		asked := slices.DeleteFunc(self.harness.PendingQuestions(self.id, params.Run), func(question *HarnessQuestionRequest) bool { return !question.Attended })
		return NewHarnessRpcSuccess(command.Id, command.Type, asked)
	}
	params := &HarnessDeadlineParams{}
	if command.Type != HarnessRpcDeadline || !command.personParams(params) || params.Network != "" || params.Agent != self.id.String() {
		return nil, ErrHarnessRpcRefused
	}
	var reading any
	var err error
	if params.Card {
		reading, err = self.harness.RunCardAction(ctx, self, params)
	} else {
		reading, err = self.harness.DeadlineAction(ctx, self, params)
	}
	if err != nil {
		return nil, err
	}
	return NewHarnessRpcSuccess(command.Id, command.Type, reading)
}
