//go:build !ios_extension && !sidecar_http

// Plan Responses (§30.7). Build only the permitted request members. A
// reasoning item belongs to the issuing provider and the encrypted journal.
// It is never a visible text delta or a different model's thinking block.
package sidecar

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
)

// Original completed reasoning items, held in the sealed assistant message.
// Byte slices keep them opaque through the journal's JSON representation.
type planReasoning struct {
	Provider string   `json:"provider"`
	Items    [][]byte `json:"items"`
}

// Only this path has access to the carry. Revalidate the item kind even
// when replaying a session that was imported on a different device.
func (self *planReasoning) appendTo(input []any, provider string) []any {
	if self == nil || self.Provider != provider {
		return input
	}
	for _, raw := range self.Items {
		var item struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(raw, &item) == nil && item.Type == "reasoning" {
			input = append(input, json.RawMessage(raw))
		}
	}
	return input
}

// Render a turn. In particular, never marshal the request itself: it also
// names the run, agent, budget and gateway grant. The system head is a
// developer message, never instructions, which newer models bill uncached on
// every request (D-CACHE-26). The effort a run starts with stays the request's
// own, and a change of it is an item where it happened, so neither breaks the
// prefix (D-CACHE-27). A plan whose provider isn't known to take that item gets
// the change as the request's own effort.
func planResponseBody(call *InferCall) ([]byte, error) {
	request := call.Request
	input := []any{}
	effort, changes := call.Effort, request.cacheEfforts
	if !InferApiResponses.changesEffortInBand(call.Entry) {
		changes = nil
	}
	if count := len(changes); count > 0 {
		if changes[count-1].next == call.Effort {
			effort = changes[0].previous
		} else {
			// The call was made at an effort the journal does not end on.
			changes = nil
		}
	}
	change := func(messageCount int) {
		for len(changes) > 0 && changes[0].afterMessages <= messageCount {
			input = append(input, map[string]any{"type": "configuration_update", "reasoning": map[string]any{"effort": planEffort(changes[0].next)}})
			changes = changes[1:]
		}
	}
	for i, message := range request.Messages {
		change(i)
		if message == nil {
			return nil, planNotAllowed()
		}
		for _, part := range message.Parts {
			if part == nil || part.Kind != InferPartText {
				return nil, inferRefused(call, InferRefusedRuleSource, "this plan takes text only")
			}
		}
		switch message.Role {
		case InferRoleTool:
			input = append(input, map[string]any{"type": "function_call_output", "call_id": message.ToolCallId, "output": message.Text()})
			continue
		case InferRoleAssistant:
			input = message.planReasoning.appendTo(input, call.Entry.Provider)
		case InferRoleSystem, InferRoleUser:
		default:
			return nil, planNotAllowed()
		}
		if len(message.Parts) > 0 {
			role := string(message.Role)
			if message.Role == InferRoleSystem {
				role = "developer"
			}
			input = append(input, map[string]any{"role": role, "content": message.Text()})
		}
		for _, tool := range message.ToolCalls {
			if message.Role != InferRoleAssistant || tool == nil {
				return nil, planNotAllowed()
			}
			input = append(input, map[string]any{"type": "function_call", "call_id": tool.Id, "name": tool.Name, "arguments": tool.Arguments})
		}
	}
	change(len(request.Messages))
	body := map[string]any{"model": call.Entry.planModelId(), "input": input, "store": false, "stream": true, "include": []string{"reasoning.encrypted_content"}}
	if request.MaxOutput > 0 {
		body["max_output_tokens"] = request.MaxOutput
	}
	if effort != InferEffortOff {
		body["reasoning"] = map[string]any{"effort": effort}
	}
	if sampling := request.Sampling; sampling != nil {
		if len(sampling.Stops) > 0 {
			return nil, inferRefused(call, InferRefusedRuleSource, "this plan does not support stop sequences")
		}
		if sampling.Temperature != nil {
			body["temperature"] = sampling.Temperature
		}
		if sampling.TopP != nil {
			body["top_p"] = sampling.TopP
		}
	}
	if len(request.Schema) > 0 {
		return nil, inferRefused(call, InferRefusedRuleSource, "this plan does not support a response schema")
	}
	tools := []any{}
	for _, tool := range request.Tools {
		if tool == nil || tool.Name == "" {
			return nil, planNotAllowed()
		}
		schema := tool.Schema
		if len(schema) == 0 {
			schema = json.RawMessage(`{"type":"object"}`)
		}
		tools = append(tools, map[string]any{"type": "function", "name": tool.Name, "description": tool.Description, "parameters": schema})
	}
	if len(tools) > 0 {
		body["tools"] = tools
	}
	if choice := inferCacheToolChoice(request, true); choice != nil {
		body["tool_choice"] = choice
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, inferRefused(call, InferRefusedRuleSource, "the plan request could not be encoded")
	}
	return raw, nil
}

// The API's word for an effort. A change to off has to say so, where a request
// that starts there leaves reasoning out.
func planEffort(effort InferEffort) string {
	if effort == InferEffortOff {
		return "none"
	}
	return string(effort)
}

// Only the fields used for stream structure, output and usage.
type planResponseFrame struct {
	Type     string `json:"type"`
	Sequence *int   `json:"sequence_number"`
	Delta    string `json:"delta"`
	Response struct {
		Id     string `json:"id"`
		Model  string `json:"model"`
		Status string `json:"status"`
		Store  bool   `json:"store"`
		Cut    struct {
			Reason string `json:"reason"`
		} `json:"incomplete_details"`
		Output []json.RawMessage `json:"output"`
		Usage  *struct {
			Input        uint64 `json:"input_tokens"`
			Output       uint64 `json:"output_tokens"`
			InputDetails struct {
				Cached uint64 `json:"cached_tokens"`
			} `json:"input_tokens_details"`
			OutputDetails struct {
				Reasoning uint64 `json:"reasoning_tokens"`
			} `json:"output_tokens_details"`
		} `json:"usage"`
	} `json:"response"`
}

// The API's word for an answer that reached its output limit.
const planCutByOutput = "max_output_tokens"

// No provider body, JSON parse error or tool text in a failure message.
var errPlanStream = errors.New("the plan returned an incomplete or invalid response")

// Drain bounded SSE frames. Only a matching completion can authorize a tool
// call. An interrupted or oversized answer never dispatches a partial tool.
func (self *planPath) responses(reader io.Reader, call *InferCall, emit InferEmit) error {
	if self.settings.ResponseFrameMaxByteCount <= 0 {
		return errPlanStream
	}
	lines := bufio.NewScanner(reader)
	lines.Buffer(nil, self.settings.ResponseFrameMaxByteCount)
	id := ""
	sequence := 0
	var done *planResponseFrame
	var text strings.Builder
	for lines.Scan() {
		line := lines.Bytes()
		if len(line) == 0 || bytes.HasPrefix(line, []byte("event:")) || line[0] == ':' {
			continue
		}
		data, ok := bytes.CutPrefix(line, []byte("data:"))
		if !ok || done != nil {
			return errPlanStream
		}
		frame := &planResponseFrame{}
		if json.Unmarshal(data, frame) != nil || frame.Sequence == nil || *frame.Sequence != sequence || frame.Type == "" {
			return errPlanStream
		}
		if sequence == 0 && frame.Type != "response.created" {
			return errPlanStream
		}
		sequence++
		switch frame.Type {
		case "response.created":
			id = frame.Response.Id
			if sequence != 1 || id == "" || frame.Response.Model != call.Entry.planModelId() || frame.Response.Store {
				return errPlanStream
			}
			emit(&InferEvent{Kind: InferEventStart})
		case "response.output_text.delta":
			text.WriteString(frame.Delta)
			emit(&InferEvent{Kind: InferEventText, Text: frame.Delta})
		case "response.completed":
			response := frame.Response
			if response.Id != id || response.Model != call.Entry.planModelId() || response.Status != "completed" || response.Store || response.Usage == nil {
				return errPlanStream
			}
			done = frame
		case "response.incomplete":
			// The answer reached its output limit, which is an answer: the agent goes on from where it stopped (§31.5).
			// Asking again would spend the plan on the same cut.
			response := frame.Response
			if response.Id != id || response.Model != call.Entry.planModelId() || response.Status != "incomplete" || response.Store || response.Usage == nil ||
				response.Cut.Reason != planCutByOutput {
				return errPlanStream
			}
			done = frame
		case "response.failed", "error":
			return errPlanStream
		}
	}
	if lines.Err() != nil || done == nil {
		return errPlanStream
	}
	return done.finish(call, text.String(), emit)
}

// Validate the final output against the text already shown, recover the
// provider's exact reasoning items and account in tokens only.
func (self *planResponseFrame) finish(call *InferCall, text string, emit InferEmit) error {
	details := self.Response.Usage
	if details.InputDetails.Cached > details.Input || details.OutputDetails.Reasoning > details.Output {
		return errPlanStream
	}
	usage := &InferUsage{InputTokens: details.Input, OutputTokens: details.Output, CachedTokens: details.InputDetails.Cached, ReasoningTokens: details.OutputDetails.Reasoning, modelExit: call.Egress,
		outputCut: self.Response.Cut.Reason == planCutByOutput}
	tools := []*InferToolCall{}
	ids := map[string]bool{}
	var completed strings.Builder
	// how many reasoning items something that goes back follows
	followed := 0
	reasoned := func() {
		if usage.planReasoning != nil {
			followed = len(usage.planReasoning.Items)
		}
	}
	for _, raw := range self.Response.Output {
		var item struct {
			Type      string `json:"type"`
			Status    string `json:"status"`
			CallId    string `json:"call_id"`
			Name      string `json:"name"`
			Arguments string `json:"arguments"`
			Content   []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		}
		if json.Unmarshal(raw, &item) != nil {
			return errPlanStream
		}
		switch item.Type {
		case "reasoning":
			if usage.planReasoning == nil {
				usage.planReasoning = &planReasoning{Provider: call.Entry.Provider}
			}
			usage.planReasoning.Items = append(usage.planReasoning.Items, raw)
		case "message":
			for _, part := range item.Content {
				if part.Type != "output_text" {
					return errPlanStream
				}
				completed.WriteString(part.Text)
				if part.Text != "" {
					reasoned()
				}
			}
		case "function_call":
			if usage.outputCut && item.Status != "completed" {
				// the cut fell in it: a part of a call is none
				continue
			}
			if item.CallId == "" || ids[item.CallId] || !json.Valid([]byte(item.Arguments)) || !slices.ContainsFunc(call.Request.Tools, func(tool *InferTool) bool { return tool != nil && tool.Name == item.Name }) {
				return errPlanStream
			}
			if allowed := call.Request.callableTools(); allowed != nil && !slices.Contains(allowed, item.Name) {
				return errPlanStream
			}
			ids[item.CallId] = true
			tools = append(tools, &InferToolCall{Id: item.CallId, Name: item.Name, Arguments: item.Arguments})
			reasoned()
		default:
			return errPlanStream
		}
	}
	if text != completed.String() {
		return errPlanStream
	}
	if usage.outputCut && usage.planReasoning != nil {
		// the reasoning the cut fell in, or whose call it cut, leads to nothing that goes back, and a company may refuse a
		// request with reasoning that nothing follows
		if usage.planReasoning.Items = usage.planReasoning.Items[:followed]; followed == 0 {
			usage.planReasoning = nil
		}
	}
	for _, tool := range tools {
		emit(&InferEvent{Kind: InferEventToolCallStart, ToolCall: tool})
		emit(&InferEvent{Kind: InferEventToolCallArgs, ToolCall: tool})
		emit(&InferEvent{Kind: InferEventToolCallEnd, ToolCall: tool})
	}
	emit(&InferEvent{Kind: InferEventUsage, Usage: usage})
	return nil
}
