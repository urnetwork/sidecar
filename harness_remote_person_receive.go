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
	if command.Type == HarnessRpcThread {
		return self.remoteThreadAct(ctx, command)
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

// Previews or applies the person's choice on one thread of this agent's run, as beside the run: the preview names the
// whole answer, and a choice is applied only with that preview's digest. No other thread is decided this way.
func (self *harnessAgent) remoteThreadAct(ctx context.Context, command *HarnessRpcCommand) (*HarnessRpcResponse, error) {
	params := &HarnessRemoteThread{}
	if !command.personParams(params) || params.Run != self.run.Id() || params.Choice == nil {
		return nil, ErrHarnessRpcRefused
	}
	choice := params.Choice
	if choice.Id == "" || choice.All || choice.Repository != "" || choice.Backlog != "" || choice.ClosePull || choice.Always ||
		choice.Practice != "" || choice.Verb != ThreadFinish && choice.Verb != ThreadDrop {
		return nil, ErrHarnessRpcRefused
	}
	id, err := threadReviewParseId(choice.Id)
	if err != nil {
		return nil, err
	}
	store, err := self.harness.threadDecisionStore()
	if err != nil {
		return nil, err
	}
	version, err := store.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	source := &version.Thread.Source
	if !threadOwnerDecides(version.Thread) || source.RunId == nil || *source.RunId != params.Run || source.AgentId == nil || *source.AgentId != self.id {
		return nil, ErrHarnessRpcRefused
	}
	if params.Digest != "" {
		if err := self.harness.ApplyThread(ctx, choice, params.Digest, SidecarActConfirmed); err != nil {
			return nil, err
		}
		return NewHarnessRpcSuccess(command.Id, command.Type, nil)
	}
	preview, err := self.harness.PreviewThread(ctx, choice)
	if err != nil {
		return nil, err
	}
	return NewHarnessRpcSuccess(command.Id, command.Type, preview)
}
