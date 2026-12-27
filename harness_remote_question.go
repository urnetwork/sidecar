//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// An agent's question on another of the person's devices (DESIGN-COMPUTE.md 33.5). A device that watches the run shows
// the question as the run's own words, and answers it on the link that brought it. The answer approves nothing, so the
// link needs no more than its watch, and the host's broker still takes one answer, for that agent, run and question.
package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
	"maps"
	"slices"
)

// One question of a watched agent, and the person's answer to it where there is one.
type HarnessRemoteQuestion struct {
	Agent    Id                       `json:"agent"`
	Run      Id                       `json:"run"`
	Response *HarnessQuestionResponse `json:"response,omitempty"`
}

// Keeps what event says of agent's questions. False refuses an event that names another agent or doesn't read. The
// caller holds the view's lock.
func (self *harnessRemoteControlView) followQuestion(agent Id, event *HarnessEvent) bool {
	switch event.Type {
	case HarnessEventQuestion:
		question := event.Question()
		if question == nil || question.AgentId != agent {
			return false
		}
		if question.Attended && !self.joined {
			self.questions[question.Id] = question
		}
	case HarnessEventQuestionAnswered:
		answer := event.QuestionAnswered()
		if answer == nil || answer.AgentId != agent {
			return false
		}
		if question := self.questions[answer.Id]; question != nil && question.AgentId == agent {
			delete(self.questions, answer.Id)
		}
	}
	return true
}

// Reads what agent's run still asks from its host, so a view opened after the question was asked shows it too.
func (self *harnessRemoteControlView) readQuestions(ctx context.Context, agent, run Id) error {
	if self.joined {
		return ErrHarnessRpcRefused
	}
	params, err := json.Marshal(&HarnessRunQuestions{Run: run})
	if err != nil {
		return err
	}
	raw, err := self.link.PersonAct(ctx, agent, HarnessRpcQuestions, params)
	if err != nil {
		return err
	}
	var asked []*HarnessQuestionRequest
	if json.Unmarshal(raw, &asked) != nil || slices.ContainsFunc(asked, func(question *HarnessQuestionRequest) bool {
		return question == nil || question.AgentId != agent || question.RunId != run || !question.Attended
	}) {
		return ErrHarnessRpcRefused
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	maps.DeleteFunc(self.questions, func(_ Id, question *HarnessQuestionRequest) bool {
		return question.AgentId == agent && question.RunId == run
	})
	for _, question := range asked {
		self.questions[question.Id] = question
	}
	return nil
}

// What agent's run still asks, oldest first.
func (self *harnessRemoteControlView) pendingQuestions(agent, run Id) []*HarnessQuestionRequest {
	self.lock.Lock()
	defer self.lock.Unlock()
	pending := []*HarnessQuestionRequest{}
	for _, question := range self.questions {
		if question.AgentId == agent && question.RunId == run {
			pending = append(pending, question)
		}
	}
	slices.SortFunc(pending, func(a, b *HarnessQuestionRequest) int {
		return cmp.Or(a.AskedAt.Compare(b.AskedAt), slices.Compare(a.Id[:], b.Id[:]))
	})
	return pending
}

// Sends the person's answer to a question this view shows. The host's question_answered ends it here, whoever answered.
func (self *harnessRemoteControlView) answerQuestion(ctx context.Context, args *HarnessRemoteQuestion) error {
	if args.Response == nil {
		return ErrHarnessQuestionAnswer
	}
	self.lock.Lock()
	question := self.questions[args.Response.Id]
	self.lock.Unlock()
	if question == nil || question.AgentId != args.Agent || question.RunId != args.Run {
		return ErrHarnessQuestionNotPending
	}
	if _, err := checkHarnessQuestionAnswers(question.Questions, args.Response.Answers); err != nil {
		return err
	}
	return self.link.answerQuestion(ctx, args)
}

// Answers on the live link a question this view watches.
func (self *HarnessManagement) answerQuestion(ctx context.Context, args *HarnessRemoteQuestion) error {
	isWatched := func() bool {
		self.host.lock.Lock()
		defer self.host.lock.Unlock()
		return self.watch != nil && self.watch.Level != "status" &&
			(len(self.watch.Agents) == 0 || slices.Contains(self.watch.Agents, args.Agent.String()))
	}
	turn := &harnessLinkTurn{agent: args.Agent, limit: self.answerTimeout()}
	return self.askInTurn(ctx, turn, self.answerTimeout(), func(ctx context.Context, link *HarnessRemoteSession) error {
		if !harnessSponsorPerson(link.codec.link) || !isWatched() {
			return ErrHarnessRpcRefused
		}
		cmd := NewHarnessRpcCommand(link.codec.newId(), HarnessRpcAnswerQuestion)
		if cmd.SetField("agent", args.Agent.String()) != nil || cmd.SetField("run", args.Run.String()) != nil ||
			cmd.SetField("response", args.Response) != nil {
			return ErrHarnessRpcRefused
		}
		reply, err := link.call(ctx, cmd, HarnessRpcAnswerQuestion)
		if err != nil {
			return err
		}
		if reply == nil || !reply.Success {
			return ErrHarnessQuestionNotPending
		}
		return nil
	})
}
