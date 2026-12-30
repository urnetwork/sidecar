//go:build !ios_extension && !sidecar_http

// How a call goes on with its agent's conversation (DESIGN-COMPUTE §6.5). An engine's conversation takes one message at a
// time and answers it, while a call may bring several since the last answer: a tool's results and what the Harness adds,
// or its note on the situation and the person's next words. Opening the conversation anew for them has the model read all
// of it again, for minutes on a computer without a fast GPU. So they become one message:
//
//	a tool's results, then the Harness's notes    the notes are the end of the last result, as the line on the turn is
//	                                              already (inferEngineNotesFolded). What a job or a call that waited came
//	                                              to is such a note. The daemon does it, since only the Harness's
//	                                              renderer knows a note (InferMessage.harnessNote)
//	the person's side alone                       one message whose text holds the marks between them, so that the model
//	                                              reads the same as from several (inferEngineConversation.joined)
//	a tool's results, then the person's words     no message holds both: the model's template ends a tool's turn with its
//	                                              results, and the person's words are never a tool's. The conversation is
//	                                              opened anew, on a copy of its start
//
// The record and a remote call have every message as it was.

package sidecar

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

// How a note starts at the end of a tool's result, as the line on the turn does.
const inferEngineNotePrefix = "[sidecar] "

// The turns make no one message.
var errInferEngineTurnsUnfit = errors.New("the turns make no one message")

// request with each of the Harness's notes at the end of the tool's result that it comes after, where nothing but notes
// comes between that and the model's answer. request is its caller's and is never changed.
func inferEngineNotesFolded(request *InferRequest) *InferRequest {
	messages := []*InferMessage{}
	for i := 0; i < len(request.Messages); i += 1 {
		message := request.Messages[i]
		messages = append(messages, message)
		if message == nil || message.Role != InferRoleTool {
			continue
		}
		end := i + 1
		for end < len(request.Messages) && request.Messages[end] != nil && request.Messages[end].harnessNote {
			end += 1
		}
		if end == i+1 || end < len(request.Messages) && (request.Messages[end] == nil || request.Messages[end].Role != InferRoleAssistant) {
			continue
		}
		folded := *message
		folded.Parts = slices.Clone(message.Parts)
		for _, note := range request.Messages[i+1 : end] {
			text := note.Text()
			if !strings.HasPrefix(text, inferEngineNotePrefix) {
				text = inferEngineNotePrefix + text
			}
			folded.Parts = append(folded.Parts, &InferPart{Kind: InferPartText, Text: "\n" + text})
		}
		messages[len(messages)-1] = &folded
		i = end - 1
	}
	if len(messages) == len(request.Messages) {
		return request
	}
	folded := *request
	folded.Messages = messages
	return &folded
}

// What the instance's conversation is sent to go on with turns, a call of key's that opens with config: those after the
// ones that it holds, as one message. nil where it holds another agent's or other turns, or they make no one message, and
// the conversation is opened anew.
func (self *inferEngineInstance) next(key string, config *inferEngineConversationConfig, turns []*inferEngineMessage) (json.RawMessage, error) {
	if self.conversation == nil || self.key != key || len(turns) <= self.turnCount {
		return nil, nil
	}
	held, err := inferEngineHistoryHash(config, turns[:self.turnCount])
	if err != nil {
		return nil, err
	}
	if held != self.history {
		return nil, nil
	}
	turns = turns[self.turnCount:]
	if len(turns) == 1 {
		return json.Marshal(turns[0])
	}
	message, err := self.conversation.joined(turns)
	if err != nil {
		return nil, nil
	}
	return message, nil
}
