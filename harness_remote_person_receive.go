//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
)

// The receiving end of a person's own act, on the agent the command names. It
// takes the same path as the app's and the terminal's, so a stale revision, a
// run that moved on and an answered question are refused the same way.
func (self *harnessAgent) remotePersonAct(ctx context.Context, command *HarnessRpcCommand) (*HarnessRpcResponse, error) {
	var reading any
	var err error
	switch command.Type {
	case HarnessRpcDeadline:
		params := &HarnessDeadlineParams{}
		if !command.personParams(params) || params.Network != "" || params.Agent != self.id.String() {
			return nil, ErrHarnessRpcRefused
		}
		if params.Card {
			reading, err = self.harness.RunCardAction(ctx, self, params)
		} else {
			reading, err = self.harness.DeadlineAction(ctx, self, params)
		}
	case HarnessRpcQuestions:
		params := &HarnessRunQuestions{}
		if !command.personParams(params) || params.Run != self.run.Id() {
			return nil, ErrHarnessRpcRefused
		}
		if params.Response != nil {
			err = self.harness.AnswerQuestion(self.id, params.Run, params.Response)
		} else {
			reading = self.harness.PendingQuestions(self.id, params.Run)
		}
	default:
		return nil, ErrHarnessRpcRefused
	}
	if err != nil {
		return nil, err
	}
	return NewHarnessRpcSuccess(command.Id, command.Type, reading)
}
