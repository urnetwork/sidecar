//go:build !ios_extension && !sidecar_http

// Final projection of the harness context at model dispatch.
package sidecar

import (
	"encoding/json"
	"strings"
)

// A copy of request as the model may read it: every text part, reasoning, tool call's arguments and tool result
// through RedactText. The request itself is left as it was. Images are sent as they are: the check reads text.
func (self *ScrubLiveCheck) RedactRequest(request *InferRequest, where *RedactWhere, fills *ScrubRunFills, sentTo *RedactionSentTo) *InferRequest {
	out, _ := self.redactRequest(request, where, fills, sentTo)
	return out
}

// The checked dispatch owns its exact prepared request. Tell it when the
// live list actually changed bytes so a clean call can retain that identity.
func (self *ScrubLiveCheck) redactRequest(request *InferRequest, where *RedactWhere, fills *ScrubRunFills, sentTo *RedactionSentTo) (*InferRequest, bool) {
	if request == nil || self == nil {
		return request, false
	}
	changed := false
	mask := func(text string) string {
		out := self.RedactText(text, where, fills, sentTo)
		changed = changed || text != out
		return out
	}
	copied := *request
	// A tool description or example in a schema is also model input. Leave
	// untouched bytes intact because the original formatting can be cached.
	schema := func(raw json.RawMessage) json.RawMessage {
		if len(raw) == 0 {
			return raw
		}
		out := mask(string(raw))
		if !json.Valid([]byte(out)) {
			changed = true
			return json.RawMessage("{}")
		}
		return json.RawMessage(out)
	}
	copied.Schema = schema(request.Schema)
	if request.Tools != nil {
		copied.Tools = make([]*InferTool, len(request.Tools))
		for i, tool := range request.Tools {
			if tool == nil {
				continue
			}
			copyTool := *tool
			copyTool.Description = mask(tool.Description)
			copyTool.Schema = schema(tool.Schema)
			copied.Tools[i] = &copyTool
		}
	}
	copied.Messages = make([]*InferMessage, 0, len(request.Messages))
	for _, message := range request.Messages {
		if message == nil {
			copied.Messages = append(copied.Messages, nil)
			continue
		}
		messageCopy := *message
		messageCopy.Parts = make([]*InferPart, 0, len(message.Parts))
		for _, part := range message.Parts {
			if part == nil || part.Kind != InferPartText {
				messageCopy.Parts = append(messageCopy.Parts, part)
				continue
			}
			partCopy := *part
			partCopy.Text = mask(part.Text)
			messageCopy.Parts = append(messageCopy.Parts, &partCopy)
		}
		// A provider may concatenate adjacent text parts before tokenizing.
		// Check the joined text when it differs from checking each part.
		for i := 0; i < len(message.Parts); {
			if message.Parts[i] == nil || message.Parts[i].Kind != InferPartText {
				i++
				continue
			}
			end := i + 1
			for end < len(message.Parts) && message.Parts[end] != nil && message.Parts[end].Kind == InferPartText {
				end++
			}
			if i+1 < end {
				var raw strings.Builder
				for _, part := range message.Parts[i:end] {
					raw.WriteString(part.Text)
				}
				joined := mask(raw.String())
				if joined != raw.String() {
					messageCopy.Parts[i].Text = joined
					for _, part := range messageCopy.Parts[i+1 : end] {
						part.Text = ""
					}
				}
			}
			i = end
		}
		messageCopy.Reasoning = mask(message.Reasoning)
		messageCopy.ToolCalls = make([]*InferToolCall, 0, len(message.ToolCalls))
		for _, call := range message.ToolCalls {
			if call == nil {
				messageCopy.ToolCalls = append(messageCopy.ToolCalls, nil)
				continue
			}
			callCopy := *call
			callCopy.Arguments = mask(call.Arguments)
			messageCopy.ToolCalls = append(messageCopy.ToolCalls, &callCopy)
		}
		copied.Messages = append(copied.Messages, &messageCopy)
	}
	return &copied, changed
}
