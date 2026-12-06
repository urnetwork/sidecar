package main

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar"
)

// Keep the initial attended view on the same session that reads its events.
// A prompt sent before the first poll can still raise a question on the tty.
func (self *urHarnessView) openEventSession(ctx context.Context, params *sidecar.HarnessAgentParams,
	agent *sidecar.HarnessAgentReply) (*sidecar.DaemonClient, error) {
	callCtx, cancel := context.WithTimeout(ctx, self.cli.settings.CallTimeout)
	defer cancel()
	client, err := self.cli.connectDaemon(callCtx, self.cli.hello(sidecar.DaemonModeControl), nil)
	if err != nil {
		return nil, err
	}
	if err := client.Call(callCtx, sidecar.HarnessDaemonMethodAgent, params, self.person, agent); err != nil {
		client.Close()
		return nil, err
	}
	return client, nil
}

type urHarnessQuestionView struct {
	mu      sync.Mutex
	request *sidecar.HarnessQuestionRequest
	answers []sidecar.HarnessQuestionAnswer
	ready   chan struct{}
}

func (self *urHarnessQuestionView) waiting() bool {
	self.mu.Lock()
	defer self.mu.Unlock()
	return self.request != nil
}

func (self *urHarnessQuestionView) accept(request *sidecar.HarnessQuestionRequest) bool {
	self.mu.Lock()
	defer self.mu.Unlock()
	if self.request != nil && self.request.Id == request.Id {
		return false
	}
	self.request, self.answers = request, nil
	select {
	case self.ready <- struct{}{}:
	default:
	}
	return true
}

func (self *urHarnessQuestionView) clear(id sidecar.Id) {
	self.mu.Lock()
	defer self.mu.Unlock()
	if self.request != nil && (id == (sidecar.Id{}) || self.request.Id == id) {
		self.request, self.answers = nil, nil
	}
}

func (self *urHarnessView) showQuestion(ctx context.Context, event *sidecar.HarnessEvent) {
	if !self.person || event.Enclave != "" {
		return
	}
	if event.Type == sidecar.HarnessEventQuestion {
		request := event.Question()
		if request == nil || !request.Attended || request.AgentId.String() != self.agent.Agent || request.RunId.String() != self.agent.Run ||
			!self.questions.accept(request) {
			return
		}
		self.renderQuestionEvent(ctx, event)
		self.notice(urHarnessQuestionPrompt(request, 0))
		return
	}
	answer := event.QuestionAnswered()
	if answer != nil && answer.AgentId.String() == self.agent.Agent && answer.RunId.String() == self.agent.Run {
		self.questions.clear(answer.Id)
		self.renderQuestionEvent(ctx, event)
	}
}

func (self *urHarnessView) renderQuestionEvent(ctx context.Context, event *sidecar.HarnessEvent) {
	if self.renderer != nil {
		self.renderer.Render(ctx, event)
		return
	}
	if render := sidecar.HarnessEventTerminalRendering(event.Type); render != nil {
		lines, err := render(event)
		if err == nil {
			for _, line := range lines {
				self.notice(line)
			}
		}
	}
}

func (self *urHarnessView) showQuestionDecisions(event *sidecar.HarnessEvent) {
	if self.json {
		return
	}
	var decisions []sidecar.HarnessQuestionDecision
	if event.Decode("decided_for_you", &decisions) {
		for _, decision := range decisions {
			line := decision.Text()
			if decision.Tainted {
				line += " (untrusted run text)"
			}
			self.notice(line)
		}
	}
}

func urHarnessQuestionPrompt(request *sidecar.HarnessQuestionRequest, index int) string {
	question := request.Questions[index]
	choices := "Enter an option number"
	if question.MultiSelect {
		choices = "Enter option numbers separated by commas"
	}
	return fmt.Sprintf("%s. %s, or type Other: followed by your answer.", question.Header, choices)
}

func (self *urHarnessView) answerQuestionLine(ctx context.Context, line string) (bool, error) {
	if !self.person || strings.HasPrefix(strings.TrimSpace(line), "/") {
		return false, nil
	}
	request, response, next, err := self.questions.line(line)
	if request == nil || err != nil {
		return request != nil, err
	}
	if response == nil {
		self.notice(urHarnessQuestionPrompt(request, next))
		return true, nil
	}
	params := &sidecar.HarnessRespondQuestionParams{
		Network: self.network, Agent: self.agent.Agent, Run: request.RunId, Response: response,
	}
	if err := self.call(ctx, sidecar.HarnessDaemonMethodRespondQuestion, params, nil); err != nil {
		return true, err
	}
	self.questions.clear(response.Id)
	return true, nil
}

func (self *urHarnessQuestionView) line(line string) (*sidecar.HarnessQuestionRequest, *sidecar.HarnessQuestionResponse, int, error) {
	self.mu.Lock()
	defer self.mu.Unlock()
	request := self.request
	if request == nil {
		return nil, nil, 0, nil
	}
	index := len(self.answers)
	if strings.TrimSpace(line) == "\x1b" {
		return request, nil, index, nil
	}
	answer, err := urHarnessQuestionAnswer(request.Questions[index], index, line)
	if err != nil {
		return request, nil, index, err
	}
	if index+1 < len(request.Questions) {
		self.answers = append(self.answers, answer)
		return request, nil, index + 1, nil
	}
	answers := append(slices.Clone(self.answers), answer)
	return request, &sidecar.HarnessQuestionResponse{Id: request.Id, Answers: answers}, 0, nil
}

func urHarnessQuestionAnswer(question sidecar.HarnessQuestion, index int, line string) (sidecar.HarnessQuestionAnswer, error) {
	answer := sidecar.HarnessQuestionAnswer{Question: index}
	if prefix, other, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(prefix), "Other") {
		if strings.TrimSpace(other) == "" || len(other) > sidecar.HarnessQuestionOtherByteCount {
			return answer, sidecar.ErrHarnessQuestionAnswer
		}
		answer.Other = &other
		return answer, nil
	}
	for _, number := range strings.Split(line, ",") {
		option, err := strconv.Atoi(strings.TrimSpace(number))
		if err != nil || option < 1 || len(question.Options) < option || slices.Contains(answer.Choices, option-1) ||
			!question.MultiSelect && len(answer.Choices) != 0 {
			return answer, sidecar.ErrHarnessQuestionAnswer
		}
		answer.Choices = append(answer.Choices, option-1)
	}
	return answer, nil
}
