//go:build !ios_extension && !sidecar_http

// Provider request forms for §50.10. The route chooses the API, never an unsigned
// catalog entry. The registered sellers still speak Chat Completions. A frontier
// half can use these writers before its direct path binds the exact bytes.
// Markers are applied only after the salted head and the complete ordered body
// are known. No clock, session id, or caller-controlled routing key enters a shared head.

package sidecar

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"
)

// The wire name of an explicit Responses marker.
const inferCacheBreakpointMember = "prompt_cache_breakpoint"

// Responses' shortest lifetime, and a breakpoint that asks for it.
const (
	inferCacheBreakpointTtl    = "30m"
	inferCacheBreakpointMarker = `{"ttl":"` + inferCacheBreakpointTtl + `"}`
)

// Whether a harness's own breakpoint asks for more than the shortest lifetime.
// One that does not read counts as one that does.
func inferCacheBreakpointLonger(marker string) bool {
	breakpoint := struct {
		Ttl string `json:"ttl"`
	}{}
	return json.Unmarshal([]byte(marker), &breakpoint) != nil || breakpoint.Ttl != "" && breakpoint.Ttl != inferCacheBreakpointTtl
}

// Limits and dates pinned by the provider's API.
type InferCacheFormSettings struct {
	// At most four writes, including an automatic top-level marker. Zero disables writes.
	MarkerMaxCount int
	// A marker sees the previous tail within twenty blocks, counting itself.
	LookbackBlockCount int
	// Gemini 4 starts charging for single-use writes on this day.
	GeminiWriteStartUnixSeconds int64
}

// The shortest retention policy, with no prewarming or keep-alive.
func DefaultInferCacheFormSettings() *InferCacheFormSettings {
	return &InferCacheFormSettings{
		MarkerMaxCount:              4,
		LookbackBlockCount:          20,
		GeminiWriteStartUnixSeconds: time.Date(2027, time.January, 12, 0, 0, 0, 0, time.UTC).Unix(),
	}
}

// Only Gemini 4 offers this dated opt-out. Compare the model segment even
// where the signed model id has a provider namespace.
func (self *InferCacheFormSettings) optOut(request *InferRequest, model string, now time.Time) bool {
	if request == nil || !request.cacheOneShot {
		return false
	}
	if self == nil {
		self = DefaultInferCacheFormSettings()
	}
	model = model[strings.LastIndexByte(model, '/')+1:]
	return (model == "gemini-4" || strings.HasPrefix(model, "gemini-4-") || strings.HasPrefix(model, "gemini-4.")) && now.Unix() >= self.GeminiWriteStartUnixSeconds
}

// A route's form, the settings used when writing it, and the device clock at dispatch.
// PersonalAccount is set by the account route only. The gateway cannot enable it.
type InferCacheForm struct {
	Api             InferApiForm
	Settings        *InferCacheFormSettings
	Now             time.Time
	PersonalAccount bool
	// The route's own effort table, for replaying in-band changes.
	Efforts map[InferEffort]string
}

// The location of a deferred tool loaded by a Messages tool result.
type inferCacheToolReference struct {
	afterParts int
	name       string
}

// A change of effort on one model after a known number of input messages.
type inferCacheEffort struct {
	afterMessages int
	previous      InferEffort
	next          InferEffort
}

// A wire block in cache order. A Messages block shares its object with its
// enclosing message. A Responses block is an input item in its own right.
type inferCacheBlock struct {
	fields map[string]any
	marker string
	// a block of the system text, which every agent of a run opens with
	leading bool
}

// Applies exactly the caller's marks at the gateway. For the Harness, marks the
// last head block, last summary and tail, plus a previous tail beyond lookback.
// A program's head runs past its system text, which is all of it that the
// agents its runs launch share (D-CACHE-5, D-CACHE-12). A marked cache keeps
// entries only at markers, so the system text's end takes a mark that is left,
// or a launched agent would read nothing of the run that launched it.
// A keep-alive ping marks only the head it renews (§50.9).
// The receipt and the recorded request never acquire any of these fields.
func (self *InferCacheForm) mark(args *InferProviderRequestArgs, blocks []*inferCacheBlock, head int, summary int, prior int, remaining int) error {
	request := args.Call.Request
	remote := args.Call.Entry.Remote
	gateway := request.Binding != nil || request.gatewayForm != ""
	if !gateway && request.cacheOneShot && len(remote.Cache.Lifetimes) > 0 {
		if first := remote.Cache.Lifetimes[0]; first != nil && first.WriteNanoUsdPerMillion > remote.InputNanoUsdPerMillion {
			return nil
		}
	}
	tail := len(blocks) - 1
	// the system text's last block
	shared := -1
	selected := make(map[int]bool)
	// On an account URnetwork pays for, a harness's own breakpoint keeps its place and not a lifetime whose price the
	// usage would not show (§50.10).
	shortest := gateway && self.Api == InferApiResponses && !self.PersonalAccount && !inferQuoteCache(args.Call.Entry, false, true).settlesLonger(self.Api)
	if !gateway {
		if tail-prior < self.Settings.LookbackBlockCount {
			prior = -1
		}
		for shared+1 < len(blocks) && blocks[shared+1].leading {
			shared += 1
		}
		places := []int{head, summary, tail, prior, shared}
		if request.cachePing != nil {
			// A mark on a renewal's own last word would be the entry its next one reads, and the head's would lapse.
			places = []int{head}
		}
		for _, index := range places {
			if index >= 0 && index <= tail && len(selected) < remaining {
				selected[index] = true
			}
		}
	}
	for index, block := range blocks {
		if gateway {
			if block.marker == "" || block.marker == "null" {
				continue
			}
		} else if !selected[index] {
			continue
		}
		if remaining <= 0 {
			return inferOpenAiRefused("too many cache markers for this API")
		}
		remaining -= 1
		member := inferCacheMarkerMember
		value := json.RawMessage(`{"type":"ephemeral"}`)
		if self.Api == InferApiResponses {
			member = inferCacheBreakpointMember
			value = json.RawMessage(inferCacheBreakpointMarker)
		}
		// a lifetime may not rise from one marker to a later one, so the system text's is the head's
		if !gateway && (index == head || index == shared) {
			switch {
			case self.Api == InferApiMessages && args.Call.cacheRetention == time.Hour:
				value = json.RawMessage(`{"type":"ephemeral","ttl":"1h"}`)
			case self.Api == InferApiResponses && args.Call.cacheRetention == 12*time.Hour:
				value = json.RawMessage(`{"ttl":"12h"}`)
			}
		}
		if gateway && self.Api == request.gatewayForm && (!shortest || !inferCacheBreakpointLonger(block.marker)) {
			value = json.RawMessage(block.marker)
		}
		block.fields[member] = value
	}
	return nil
}

// One deterministic request for a direct provider. This builds the body before
// authorization and never opens a route, starts a stream, or writes the journal.
func (self *InferCacheForm) BuildRequest(args *InferProviderRequestArgs) (*InferProviderRequest, error) {
	if self == nil || self.Settings == nil || args == nil || args.Call == nil || args.Call.Entry == nil ||
		args.Call.Entry.Remote == nil || args.Call.Entry.Remote.Cache == nil {
		return nil, inferOpenAiRefused("the route has no cache description")
	}
	// Check the shared request invariants, including maximum output and caller randomness.
	common, err := inferOpenAiRequestBody(args)
	if err != nil {
		return nil, err
	}
	request := args.Call.Request
	for _, message := range request.Messages {
		if message == nil {
			return nil, inferOpenAiRefused("empty message")
		}
	}
	remote := args.Call.Entry.Remote
	marked := remote.Cache.Mode == InferCacheModeMarked
	if !marked && remote.Cache.Mode != InferCacheModeAutomatic {
		return nil, inferOpenAiRefused("unknown cache mode")
	}
	if self.Api == InferApiChatCompletions {
		if marked {
			return nil, inferOpenAiRefused("this chat route caches automatically")
		}
		if self.Settings.optOut(request, args.ProviderModelId, self.Now) {
			common.CacheControl = json.RawMessage(`{"mode":"off"}`)
		}
		return inferOpenAiRequest(common, nil)
	}
	if self.Api != InferApiMessages && self.Api != InferApiResponses {
		return nil, inferOpenAiRefused("unknown cache API")
	}
	responses := self.Api == InferApiResponses
	body := map[string]any{"model": args.ProviderModelId, "stream": true}
	path := "/v1/messages"
	maxField := "max_tokens"
	remaining := self.Settings.MarkerMaxCount
	effort := args.EffortParameter
	if len(request.cacheEfforts) > 0 {
		var ok bool
		effort, ok = self.Efforts[request.cacheEfforts[0].previous]
		if !ok {
			return nil, inferOpenAiRefused("the initial effort is unavailable")
		}
	}
	if responses {
		path = "/v1/responses"
		maxField = "max_output_tokens"
		body["store"] = false
		body["user"] = hex.EncodeToString(args.CallerValue)
		key, err := InferCacheSaltRoutingKey(args.CacheSaltLine)
		if err != nil {
			return nil, err
		}
		if self.PersonalAccount && request.gatewayCacheKey != "" {
			key = request.gatewayCacheKey
		}
		body["prompt_cache_key"] = key
		if marked {
			body["prompt_cache_options"] = map[string]string{"mode": "explicit", "ttl": inferCacheBreakpointTtl}
		} else {
			body["prompt_cache_retention"] = "in_memory"
			if args.Call.cacheRetention == 24*time.Hour && request.Binding == nil && request.gatewayForm == "" {
				body["prompt_cache_retention"] = "24h"
			}
		}
		if effort != "" {
			body["reasoning"] = map[string]string{"effort": effort}
		}
	} else {
		body["metadata"] = map[string]string{"user_id": hex.EncodeToString(args.CallerValue)}
		if effort != "" {
			body["output_config"] = map[string]string{"effort": effort}
		}
		if marked && request.gatewayCacheControl != "" && request.gatewayCacheControl != "null" {
			body[inferCacheMarkerMember] = json.RawMessage(request.gatewayCacheControl)
			remaining -= 1
		}
	}
	if common.MaxTokens > 0 {
		body[maxField] = common.MaxTokens
	}
	if common.Temperature != nil {
		body["temperature"] = *common.Temperature
	}
	if common.TopP != nil {
		body["top_p"] = *common.TopP
	}
	if len(common.Stop) > 0 {
		if responses {
			return nil, inferOpenAiRefused("Responses does not support stop sequences")
		}
		body["stop_sequences"] = common.Stop
	}
	if len(request.Schema) > 0 {
		schema := map[string]any{"type": "json_schema", "schema": request.Schema}
		if responses {
			schema["name"] = inferOpenAiSchemaName
			body["text"] = map[string]any{"format": schema}
		} else {
			body["output_config"] = map[string]any{"effort": effort, "format": schema}
		}
	}
	tools := []map[string]any{}
	for _, tool := range request.Tools {
		fields := map[string]any{"name": tool.Name, "description": tool.Description}
		schema := tool.Schema
		if len(schema) == 0 {
			schema = json.RawMessage(`{"type":"object"}`)
		}
		canonical, err := CanonicalJson(schema)
		if err != nil {
			return nil, inferOpenAiRefused("invalid tool schema")
		}
		if responses {
			fields["type"] = "function"
			fields["parameters"] = json.RawMessage(canonical)
		} else {
			fields["input_schema"] = json.RawMessage(canonical)
			if tool.deferLoading != nil {
				fields["defer_loading"] = *tool.deferLoading
			}
			if marked && self.PersonalAccount && tool.cacheMarker != "" && tool.cacheMarker != "null" {
				fields[inferCacheMarkerMember] = json.RawMessage(tool.cacheMarker)
				remaining -= 1
			}
		}
		tools = append(tools, fields)
	}
	if remaining < 0 {
		return nil, inferOpenAiRefused("too many cache markers for this API")
	}
	if len(tools) > 0 {
		body["tools"] = tools
	}
	if choice := inferCacheToolChoice(request, responses); choice != nil {
		body["tool_choice"] = choice
	}
	blocks, head, summary, prior, err := self.content(body, args)
	if err != nil {
		return nil, err
	}
	if marked {
		if err := self.mark(args, blocks, head, summary, prior, remaining); err != nil {
			return nil, err
		}
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	header := http.Header{}
	header.Set("Content-Type", inferOpenAiContentType)
	return &InferProviderRequest{Method: http.MethodPost, Path: path, Header: header, Body: encoded, Stream: true}, nil
}

// Narrows the callable tools while retaining the parent's entire declaration in the prefix.
func inferCacheToolChoice(request *InferRequest, responses bool) any {
	choice := request.ToolChoice
	if allowed := request.callableTools(); responses && allowed != nil {
		if len(allowed) == 0 || choice == "none" {
			return "none"
		}
		tools := []map[string]string{}
		for _, name := range allowed {
			tools = append(tools, map[string]string{"type": "function", "name": name})
		}
		mode := "auto"
		if choice == "required" {
			mode = choice
		}
		return map[string]any{"type": "allowed_tools", "mode": mode, "tools": tools}
	}
	if choice == "" {
		return nil
	}
	if slices.Contains(inferOpenAiToolChoiceWords, choice) {
		if responses {
			return choice
		}
		if choice == "required" {
			choice = "any"
		}
		return map[string]string{"type": choice}
	}
	kind := "tool"
	if responses {
		kind = "function"
	}
	return map[string]string{"type": kind, "name": choice}
}

// Converts a text or image part into the corresponding provider block.
func inferCachePart(part *InferPart, role InferRole, responses bool) (map[string]any, error) {
	if part == nil {
		return nil, inferOpenAiRefused("empty content part")
	}
	switch part.Kind {
	case InferPartText:
		if responses {
			kind := "input_text"
			if role == InferRoleAssistant {
				kind = "output_text"
			}
			return map[string]any{"type": kind, "text": part.Text}, nil
		}
		return map[string]any{"type": "text", "text": part.Text}, nil
	case InferPartImage:
		if len(part.Data) == 0 || !strings.HasPrefix(part.MediaType, "image/") {
			return nil, inferOpenAiRefused("invalid image")
		}
		data := base64.StdEncoding.EncodeToString(part.Data)
		if responses {
			return map[string]any{"type": "input_image", "image_url": "data:" + part.MediaType + ";base64," + data}, nil
		}
		return map[string]any{"type": "image", "source": map[string]string{"type": "base64", "media_type": part.MediaType, "data": data}}, nil
	}
	return nil, inferOpenAiRefused("unknown content part")
}

// Writes the conversation in order, collecting the block boundaries while the
// form is built. The previous tail ends immediately before the last assistant
// reply. A model change stays at its journal position, outside the frozen head.
func (self *InferCacheForm) content(body map[string]any, args *InferProviderRequestArgs) ([]*inferCacheBlock, int, int, int, error) {
	request := args.Call.Request
	responses := self.Api == InferApiResponses
	blocks := []*inferCacheBlock{}
	input := []map[string]any{}
	system := []map[string]any{}
	head, summary, prior := -1, -1, -1
	// A Responses text block is one item so each Messages breakpoint has an exact peer.
	add := func(role string, fields map[string]any, marker string, leading bool) {
		if responses {
			if role != "" {
				fields = map[string]any{"type": "message", "role": role, "content": []any{fields}}
			}
			input = append(input, fields)
		} else if leading {
			system = append(system, fields)
		} else {
			if len(input) == 0 || input[len(input)-1]["role"] != role {
				input = append(input, map[string]any{"role": role, "content": []map[string]any{}})
			}
			last := input[len(input)-1]
			last["content"] = append(last["content"].([]map[string]any), fields)
		}
		blocks = append(blocks, &inferCacheBlock{fields: fields, marker: marker, leading: leading})
		if leading {
			head = len(blocks) - 1
		}
	}
	headRole, kind := "system", "text"
	if responses {
		headRole, kind = "developer", "input_text"
	}
	salt := args.CacheSaltLine
	start := 0
	for start < len(request.Messages) && request.Messages[start].Role == InferRoleSystem {
		for _, part := range request.Messages[start].Parts {
			if part == nil || part.Kind != InferPartText {
				return nil, 0, 0, 0, inferOpenAiRefused("the system head holds non-text content")
			}
			text := part.Text
			if salt != "" {
				text = inferCacheSaltText(salt, text)
				salt = ""
			}
			add(headRole, map[string]any{"type": kind, "text": text}, part.cacheMarker, true)
		}
		start += 1
	}
	if salt != "" {
		add(headRole, map[string]any{"type": kind, "text": salt}, "", true)
	}
	// Fixed program instructions keep their user role. A variable input,
	// summary or tool call closes this span for the rest of the conversation.
	opening := request.cacheProgramId != (Id{})
	changes := request.cacheEfforts
	// The words of the Harness's own loads. A result that refers to tools holds nothing else, the shape Anthropic gives a
	// tool search of one's own, and a turn's results come before any text, so the words follow the last of them.
	words := []map[string]any{}
	for index := start; index <= len(request.Messages); index += 1 {
		if index == len(request.Messages) || request.Messages[index].Role != InferRoleTool {
			for _, value := range words {
				add("user", value, "", false)
			}
			words = nil
		}
		for len(changes) > 0 && changes[0].afterMessages <= index {
			update, ok := self.Efforts[changes[0].next]
			if !ok {
				return nil, 0, 0, 0, inferOpenAiRefused("an effort change has no parameter")
			}
			if responses {
				add("", map[string]any{"type": "configuration_update", "reasoning": map[string]string{"effort": update}}, "", false)
			} else {
				add("system", map[string]any{"type": "text", "text": "Reasoning effort: " + update}, "", false)
			}
			changes = changes[1:]
		}
		if index == len(request.Messages) {
			break
		}
		message := request.Messages[index]
		role := string(message.Role)
		if message.Role == InferRoleAssistant {
			prior = len(blocks) - 1
		}
		if message.Role == InferRoleSystem && responses {
			role = "developer"
		}
		if message.Role == InferRoleTool {
			content := []map[string]any{}
			// Claude Code may mark the text inside a result, not the result. Messages takes that marker where it is. A
			// Responses output is one item, so the last of its inner markers is the item's, unless it has its own.
			marker := message.cacheMarker
			references := message.cacheToolReferences
			apart := !responses && request.gatewayForm == "" && len(references) > 0
			for index := 0; index <= len(message.Parts); index += 1 {
				for !responses && len(references) > 0 && references[0].afterParts == index {
					content = append(content, map[string]any{"type": "tool_reference", "tool_name": references[0].name})
					references = references[1:]
				}
				if index == len(message.Parts) {
					break
				}
				part := message.Parts[index]
				value, err := inferCachePart(part, InferRoleUser, responses)
				if err != nil {
					return nil, 0, 0, 0, err
				}
				if apart {
					words = append(words, value)
					continue
				}
				content = append(content, value)
				if part.cacheMarker != "" && part.cacheMarker != "null" {
					if !responses {
						blocks = append(blocks, &inferCacheBlock{fields: value, marker: part.cacheMarker})
					} else if message.cacheMarker == "" || message.cacheMarker == "null" {
						marker = part.cacheMarker
					}
				}
			}
			if responses {
				add("", map[string]any{"type": "function_call_output", "call_id": message.ToolCallId, "output": content}, marker, false)
			} else {
				add("user", map[string]any{"type": "tool_result", "tool_use_id": message.ToolCallId, "content": content}, message.cacheMarker, false)
			}
			continue
		}
		calls := message.ToolCalls
		for i := 0; i <= len(message.Parts); i += 1 {
			for len(calls) > 0 && (i == len(message.Parts) || (request.gatewayForm != "" && calls[0].afterParts <= i)) {
				call := calls[0]
				arguments, err := CanonicalJson([]byte(call.Arguments))
				if err != nil {
					return nil, 0, 0, 0, inferOpenAiRefused("invalid tool arguments")
				}
				if responses {
					add("", map[string]any{"type": "function_call", "name": call.Name, "call_id": call.Id, "arguments": string(arguments)}, call.cacheMarker, false)
				} else {
					add(role, map[string]any{"type": "tool_use", "name": call.Name, "id": call.Id, "input": json.RawMessage(arguments)}, call.cacheMarker, false)
				}
				calls = calls[1:]
			}
			if i < len(message.Parts) {
				part := message.Parts[i]
				value, err := inferCachePart(part, message.Role, responses)
				if err != nil {
					return nil, 0, 0, 0, err
				}
				add(role, value, part.cacheMarker, false)
			}
		}
		opening = opening && message.Role == InferRoleUser && message.cacheOpening
		if opening {
			head = len(blocks) - 1
		}
		if message.cacheSummary {
			summary = len(blocks) - 1
		}
	}
	if responses {
		body["input"] = input
	} else {
		body["system"] = system
		body["messages"] = input
	}
	return blocks, head, summary, prior, nil
}

// Replays an effort change only within one canonical provider and model. The
// journal supplies its exact boundary so retries reconstruct the same bytes.
func (self *InferRequest) noteCacheEffort(previous string, next string) {
	if previous == next {
		return
	}
	before, after := strings.LastIndexByte(previous, '-'), strings.LastIndexByte(next, '-')
	if before < 0 || after < 0 || previous[:before] != next[:after] {
		self.cacheEfforts = nil
		return
	}
	old, oldErr := ParseInferEffort(previous[before+1:])
	current, err := ParseInferEffort(next[after+1:])
	if oldErr == nil && err == nil {
		self.cacheEfforts = append(self.cacheEfforts, inferCacheEffort{afterMessages: len(self.Messages), previous: old, next: current})
	}
}
