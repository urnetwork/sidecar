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

// OpenAI's plan route takes this app's functions in a namespace alone, whose name comes back with each call: an identifier.
const (
	planToolNamespace     = "sidecar"
	planToolNamespaceText = "The tools of this session."
)

// Render a turn. In particular, never marshal the request itself: it also
// names the run, agent, budget and gateway grant. The system head is a
// developer message, never instructions, which newer models bill uncached on
// every request (D-CACHE-26). The effort is always the request's own: no
// company names an item for its change on a plan (changesEffortInBand).
//
// OpenAI's route for plans takes less than its other one (Sign in with ChatGPT's limits): no system role, functions in
// a namespace, and no output limit or sampling at all, which a plan's call then leaves to the company. xAI takes the
// usual form.
func planResponseBody(call *InferCall) ([]byte, error) {
	request := call.Request
	limited := call.Entry.Provider == PlanIdChatGpt
	input := []any{}
	for _, message := range request.Messages {
		if message == nil {
			return nil, planNotAllowed()
		}
		content, images, err := planContent(call, message)
		if err != nil {
			return nil, err
		}
		role := string(message.Role)
		switch message.Role {
		case InferRoleTool:
			output := map[string]any{"type": "function_call_output", "call_id": message.ToolCallId, "output": message.Text()}
			if images {
				output["output"] = content
			}
			input = append(input, output)
			continue
		case InferRoleAssistant:
			input = message.planReasoning.appendTo(input, call.Entry.Provider)
		case InferRoleSystem:
			role = "developer"
		case InferRoleUser:
		default:
			return nil, planNotAllowed()
		}
		if images {
			input = append(input, map[string]any{"role": role, "content": content})
		} else if len(message.Parts) > 0 {
			input = append(input, map[string]any{"role": role, "content": message.Text()})
		}
		for _, tool := range message.ToolCalls {
			if message.Role != InferRoleAssistant || tool == nil {
				return nil, planNotAllowed()
			}
			item := map[string]any{"type": "function_call", "call_id": tool.Id, "name": tool.Name, "arguments": tool.Arguments}
			if limited {
				item["namespace"] = planToolNamespace
			}
			input = append(input, item)
		}
	}
	body := map[string]any{"model": call.Entry.planModelId(), "input": input, "store": false, "stream": true, "include": []string{"reasoning.encrypted_content"}}
	if request.MaxOutput > 0 && !limited {
		body["max_output_tokens"] = request.MaxOutput
	}
	if call.Effort != InferEffortOff {
		body["reasoning"] = map[string]any{"effort": call.Effort}
	}
	if sampling := request.Sampling; sampling != nil {
		if len(sampling.Stops) > 0 {
			return nil, inferRefused(call, InferRefusedRuleSource, "this plan does not support stop sequences")
		}
		if sampling.Temperature != nil && !limited {
			body["temperature"] = sampling.Temperature
		}
		if sampling.TopP != nil && !limited {
			body["top_p"] = sampling.TopP
		}
	}
	if len(request.Schema) > 0 {
		return nil, inferRefused(call, InferRefusedRuleSource, "this plan does not support a response schema")
	}
	choice := inferCacheToolChoice(request, true)
	offered := func(name string) bool { return true }
	if limited {
		choice, offered = planLimitedToolChoice(request)
	}
	tools := []any{}
	for _, tool := range request.Tools {
		if tool == nil || tool.Name == "" {
			return nil, planNotAllowed()
		}
		if !offered(tool.Name) {
			continue
		}
		schema := tool.Schema
		if len(schema) == 0 {
			schema = json.RawMessage(`{"type":"object"}`)
		}
		tools = append(tools, map[string]any{"type": "function", "name": tool.Name, "description": tool.Description, "parameters": schema})
	}
	if len(tools) > 0 {
		body["tools"] = tools
		if limited {
			body["tools"] = []any{map[string]any{"type": "namespace", "name": planToolNamespace, "description": planToolNamespaceText, "tools": tools}}
		}
	}
	if choice != nil && (len(tools) > 0 || !limited) {
		body["tool_choice"] = choice
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, inferRefused(call, InferRefusedRuleSource, "the plan request could not be encoded")
	}
	return raw, nil
}

// A message's parts as Responses content, and whether an image is among them.
func planContent(call *InferCall, message *InferMessage) ([]any, bool, error) {
	content, images := []any{}, false
	for _, part := range message.Parts {
		block, err := inferCachePart(part, message.Role, true)
		if err != nil {
			return nil, false, planNotAllowed()
		}
		if part.Kind == InferPartImage {
			if !slices.Contains(call.Entry.Modalities, InferModalityImage) || message.Role != InferRoleUser && message.Role != InferRoleTool {
				return nil, false, inferRefused(call, InferRefusedRuleSource, "this plan's model takes text only")
			}
			images = true
		}
		content = append(content, block)
	}
	return content, images, nil
}

// OpenAI documents no way to name a function of a namespace in a request's choice, so what the model may call is all it
// is told of: the choice in one word, and whether a tool is offered.
func planLimitedToolChoice(request *InferRequest) (any, func(string) bool) {
	callable := request.callableTools()
	offered := func(name string) bool { return callable == nil || slices.Contains(callable, name) }
	switch request.ToolChoice {
	case "":
		return nil, offered
	case "auto", "none", "required":
		return request.ToolChoice, offered
	}
	named := request.ToolChoice
	return "required", func(name string) bool { return name == named && offered(name) }
}

// Only the fields used for stream structure, output and usage.
type planResponseFrame struct {
	Type     string          `json:"type"`
	Sequence *int            `json:"sequence_number"`
	Delta    string          `json:"delta"`
	Item     json.RawMessage `json:"item"`
	// An error frame's own code, and the error of one that carries it whole.
	Code     string          `json:"code"`
	Error    planCallRefusal `json:"error"`
	Response struct {
		Id     string          `json:"id"`
		Status string          `json:"status"`
		Store  bool            `json:"store"`
		Error  planCallRefusal `json:"error"`
		Cut    struct {
			Reason string `json:"reason"`
		} `json:"incomplete_details"`
		Output []json.RawMessage `json:"output"`
		Usage  planResponseUsage `json:"usage"`
	} `json:"response"`
}

// The tokens of an answer, zero where the company names none.
type planResponseUsage struct {
	Input        uint64 `json:"input_tokens"`
	Output       uint64 `json:"output_tokens"`
	InputDetails struct {
		Cached uint64 `json:"cached_tokens"`
	} `json:"input_tokens_details"`
	OutputDetails struct {
		Reasoning uint64 `json:"reasoning_tokens"`
	} `json:"output_tokens_details"`
}

// The API's word for an answer that reached its output limit.
const planCutByOutput = "max_output_tokens"

// No provider body, JSON parse error or tool text in a failure message.
var errPlanStream = errors.New("the plan returned an incomplete or invalid response")

// The company ended an answer it had begun, as at a limit reached meanwhile.
type planStreamRefusal struct {
	refusal planCallRefusal
}

// The code's word alone.
func (self *planStreamRefusal) Error() string {
	return "the plan ended its answer: " + planRefusalWord(self.refusal.Code)
}

// Drain bounded SSE frames. Only a matching completion can authorize a tool
// call. An interrupted or oversized answer never dispatches a partial tool.
// The model an answer names is the company's own spelling, often with a date, so it is not compared with the one asked.
func (self *planPath) responses(reader io.Reader, call *InferCall, emit InferEmit) error {
	if self.settings.ResponseFrameMaxByteCount <= 0 {
		return errPlanStream
	}
	lines := bufio.NewScanner(reader)
	lines.Buffer(nil, self.settings.ResponseFrameMaxByteCount)
	id := ""
	sequence := -1
	items := []json.RawMessage{}
	var done *planResponseFrame
	var text strings.Builder
	for lines.Scan() {
		line := lines.Bytes()
		if len(line) == 0 || bytes.HasPrefix(line, []byte("event:")) || line[0] == ':' {
			continue
		}
		data, ok := bytes.CutPrefix(line, []byte("data:"))
		if ok && string(bytes.TrimSpace(data)) == "[DONE]" {
			continue
		}
		if !ok || done != nil {
			return errPlanStream
		}
		frame := &planResponseFrame{}
		if json.Unmarshal(data, frame) != nil || frame.Type == "" {
			return errPlanStream
		}
		if frame.Sequence != nil {
			if *frame.Sequence <= sequence {
				return errPlanStream
			}
			sequence = *frame.Sequence
		}
		switch frame.Type {
		case "response.created":
			if id != "" || frame.Response.Id == "" || frame.Response.Store {
				return errPlanStream
			}
			id = frame.Response.Id
			emit(&InferEvent{Kind: InferEventStart})
			continue
		case "response.failed", "error":
			// a refusal can come before anything else
			refusal := frame.Response.Error
			if refusal.Code == "" {
				refusal = frame.Error
			}
			if refusal.Code == "" {
				refusal.Code = frame.Code
			}
			return &planStreamRefusal{refusal: refusal}
		}
		if id == "" {
			return errPlanStream
		}
		switch frame.Type {
		case "response.output_item.done":
			items = append(items, frame.Item)
		case "response.output_text.delta", "response.refusal.delta":
			text.WriteString(frame.Delta)
			emit(&InferEvent{Kind: InferEventText, Text: frame.Delta})
		case "response.completed":
			response := &frame.Response
			if response.Id != id || response.Status != "completed" || response.Store {
				return errPlanStream
			}
			if len(response.Output) == 0 {
				// named item by item alone
				response.Output = items
			}
			done = frame
		case "response.incomplete":
			// The answer reached its output limit, which is an answer: the agent goes on from where it stopped (§31.5).
			// Asking again would spend the plan on the same cut.
			response := &frame.Response
			if response.Id != id || response.Status != "incomplete" || response.Store || response.Cut.Reason != planCutByOutput {
				return errPlanStream
			}
			if len(response.Output) == 0 {
				response.Output = items
			}
			done = frame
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
			Namespace string `json:"namespace"`
			Name      string `json:"name"`
			Arguments string `json:"arguments"`
			Content   []struct {
				Type    string `json:"type"`
				Text    string `json:"text"`
				Refusal string `json:"refusal"`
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
				switch part.Type {
				case "output_text":
					completed.WriteString(part.Text)
				case "refusal":
					completed.WriteString(part.Refusal)
				default:
					return errPlanStream
				}
				if part.Text != "" || part.Refusal != "" {
					reasoned()
				}
			}
		case "function_call":
			if usage.outputCut && item.Status != "completed" {
				// the cut fell in it: a part of a call is none
				continue
			}
			if item.Namespace != "" && item.Namespace != planToolNamespace || item.CallId == "" || ids[item.CallId] || !json.Valid([]byte(item.Arguments)) || !slices.ContainsFunc(call.Request.Tools, func(tool *InferTool) bool { return tool != nil && tool.Name == item.Name }) {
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
